//! Hardened Shadow Worktree Staging, Stale Artifact Pruning, and Fail-Closed Symlink Scrubbing
//! (`SERAPH-S3-02`, `#70`).

#![forbid(unsafe_code)]

use super::assets::{read_nofollow_bytes_exact_cap, remove_tree_nofollow};
use super::dirs::{MAX_LOCKFILE_BYTES, compute_workspace_lockfile_digest};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

fn ensure_worktree_subdir_nofollow(dst_dir: &Path, canon_worktree_root: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dst_dir) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            fs::remove_file(dst_dir)?;
            fs::DirBuilder::new().mode(0o700).create(dst_dir)?;
        }
        Ok(_) => {
            fs::set_permissions(dst_dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(dst_dir)?;
        }
        Err(e) => return Err(e),
    }
    let canon_dst = fs::canonicalize(dst_dir)?;
    if !canon_dst.starts_with(canon_worktree_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "shadow worktree directory '{}' escaped root '{}' (resolved '{}')",
                dst_dir.display(),
                canon_worktree_root.display(),
                canon_dst.display()
            ),
        ));
    }
    Ok(())
}

/// Synchronize workspace source files into `canon_worktree` without following symlinks, pruning
/// stale prior-run entries and failing closed on ANY symlink-scrub error (`#70`).
pub fn stage_shadow_worktree(
    canon_workspace: &Path,
    canon_worktree: &Path,
) -> io::Result<usize> {
    if let Ok(m) = fs::symlink_metadata(canon_worktree) {
        if m.file_type().is_symlink() || !m.file_type().is_dir() {
            remove_tree_nofollow(canon_worktree)?;
            fs::DirBuilder::new().recursive(true).mode(0o700).create(canon_worktree)?;
        }
    } else {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(canon_worktree)?;
    }
    let canon_worktree_root = fs::canonicalize(canon_worktree)?;

    let lock_digest = compute_workspace_lockfile_digest(canon_workspace);
    let stamp_path = canon_worktree_root.join(".cortex-lockfile.blake3");
    if let Ok(m) = fs::symlink_metadata(&stamp_path)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        remove_tree_nofollow(&stamp_path)?;
    }
    let prev_digest = read_nofollow_bytes_exact_cap(&stamp_path, 256)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let lock_changed = prev_digest.trim() != lock_digest.as_str();

    let mut copied_files = 0usize;
    sync_dir_nofollow(
        canon_workspace,
        &canon_worktree_root,
        &canon_worktree_root,
        true,
        lock_changed,
        &mut copied_files,
    )?;

    if let Ok(m) = fs::symlink_metadata(&stamp_path)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        remove_tree_nofollow(&stamp_path)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&stamp_path)?;
    f.write_all(lock_digest.as_bytes())?;
    Ok(copied_files)
}

pub(crate) fn sync_dir_nofollow(
    src_dir: &Path,
    dst_dir: &Path,
    canon_worktree_root: &Path,
    is_root: bool,
    refresh_node_modules: bool,
    copied_files: &mut usize,
) -> io::Result<()> {
    ensure_worktree_subdir_nofollow(dst_dir, canon_worktree_root)?;
    let mut expected_names: HashSet<OsString> = HashSet::new();
    if is_root {
        expected_names.insert(OsString::from(".cortex-lockfile.blake3"));
    }

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let name_lower = name.to_ascii_lowercase();

        // Case-insensitive filtering protects macOS APFS / case-insensitive volumes (`M13-APFS`).
        if matches!(
            name_lower.as_str(),
            ".git" | "target" | ".cortex" | ".cortex-tier2-out" | ".agents" | ".agent"
                | "_agents" | "_agent" | ".claude" | ".cursor" | ".opencode" | ".pi" | ".gemini"
                | ".cortex-lockfile.blake3"
        ) || (is_root && name_lower.starts_with(".env"))
            || name_lower == ".env"
            || name_lower.starts_with(".env.")
        {
            continue;
        }

        let src_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        let dst_path = dst_dir.join(&name_os);
        if name_lower == "node_modules" && meta.is_dir() {
            expected_names.insert(name_os);
            let dst_is_real_dir = fs::symlink_metadata(&dst_path)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false);
            if refresh_node_modules || !dst_is_real_dir {
                clone_or_copy_vendor_dir(&src_path, &dst_path, canon_worktree_root)?;
            } else {
                scrub_escaping_symlinks_in_tree(&dst_path, canon_worktree_root)?;
            }
            continue;
        }

        if meta.is_dir() {
            expected_names.insert(name_os);
            sync_dir_nofollow(
                &src_path,
                &dst_path,
                canon_worktree_root,
                false,
                refresh_node_modules,
                copied_files,
            )?;
        } else if meta.is_file() && meta.len() <= MAX_LOCKFILE_BYTES as u64 {
            expected_names.insert(name_os);
            if let Ok(dm) = fs::symlink_metadata(&dst_path)
                && (dm.file_type().is_symlink() || !dm.file_type().is_file())
            {
                remove_tree_nofollow(&dst_path)?;
            }
            copy_regular_file_nofollow(&src_path, &dst_path, meta.permissions().mode())?;
            *copied_files += 1;
        }
    }

    // Prune stale or attacker-planted prior-run entries not present in source (`#70`).
    for dst_entry_res in fs::read_dir(dst_dir)? {
        let dst_entry = dst_entry_res?;
        if !expected_names.contains(&dst_entry.file_name()) {
            remove_tree_nofollow(&dst_entry.path())?;
        }
    }
    Ok(())
}

fn clone_or_copy_vendor_dir(
    src: &Path,
    dst: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    remove_tree_nofollow(dst)?;
    #[cfg(target_os = "macos")]
    {
        if let Ok(status) = Command::new("/bin/cp").arg("-cR").arg(src).arg(dst).status()
            && status.success()
        {
            scrub_escaping_symlinks_in_tree(dst, canon_worktree_root)?;
            return Ok(());
        }
    }
    let mut dummy = 0usize;
    sync_dir_nofollow(src, dst, canon_worktree_root, false, false, &mut dummy)
}

/// Walk a cloned vendor tree strictly via `symlink_metadata`, deleting any escaping symlink and
/// failing closed on ANY metadata/read_dir/remove error (e.g. `0000` chmod'd subdir, `#70`).
pub(crate) fn scrub_escaping_symlinks_in_tree(
    dir: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return remove_tree_nofollow(dir);
    }
    let canon_dir = fs::canonicalize(dir)?;
    if !canon_dir.starts_with(canon_worktree_root) {
        return remove_tree_nofollow(dir);
    }

    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let em = fs::symlink_metadata(&entry_path)?;
        let ft = em.file_type();
        if ft.is_symlink() {
            let allow_internal = match fs::read_link(&entry_path) {
                Ok(link_target) if !link_target.is_absolute() => fs::canonicalize(&entry_path)
                    .map(|canon_target| canon_target.starts_with(canon_worktree_root))
                    .unwrap_or(false),
                _ => false,
            };
            if !allow_internal {
                fs::remove_file(&entry_path)?;
            }
        } else if ft.is_dir() {
            scrub_escaping_symlinks_in_tree(&entry_path, canon_worktree_root)?;
        } else if !ft.is_file() {
            fs::remove_file(&entry_path)?;
        }
    }
    Ok(())
}

fn copy_regular_file_nofollow(src: &Path, dst: &Path, src_mode: u32) -> io::Result<()> {
    let mut r_opts = OpenOptions::new();
    r_opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut reader = r_opts.open(src)?;
    let r_meta = reader.metadata()?;
    if !r_meta.file_type().is_file() {
        return Ok(());
    }

    let mode = if (src_mode & 0o111) != 0 { 0o700 } else { 0o600 };
    let mut w_opts = OpenOptions::new();
    w_opts
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW);
    let mut writer = w_opts.open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}
