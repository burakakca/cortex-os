//! Hardened Shadow Worktree Staging, Stale Artifact Pruning, and Fail-Closed Symlink Scrubbing
//! (`SERAPH-S3-02`, `#70`).

#![forbid(unsafe_code)]

use super::assets::{is_regular_file_nofollow, read_nofollow_bytes_exact_cap, remove_tree_nofollow};
use super::dirs::{MAX_LOCKFILE_BYTES, compute_workspace_lockfile_digest};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

const MAX_SCRUB_PASSES: usize = 64;

fn ensure_worktree_subdir_nofollow(
    dst_dir: &Path,
    canon_worktree_root: &Path,
) -> io::Result<PathBuf> {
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
    Ok(canon_dst)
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

fn is_excluded_secret_or_governance_name(name_lower: &str) -> bool {
    matches!(
        name_lower,
        ".git"
            | ".cortex"
            | ".cortex-tier2-out"
            | ".agents"
            | ".agent"
            | "_agents"
            | "_agent"
            | ".claude"
            | ".cursor"
            | ".opencode"
            | ".pi"
            | ".gemini"
            | ".cortex-lockfile.blake3"
    ) || name_lower == ".env"
        || name_lower.starts_with(".env.")
}

fn is_relative_symlink_lexically_within_root(
    canon_parent_dir: &Path,
    link_target: &Path,
    canon_worktree_root: &Path,
) -> bool {
    if link_target.as_os_str().is_empty() || link_target.is_absolute() {
        return false;
    }
    let Ok(rel_parent) = canon_parent_dir.strip_prefix(canon_worktree_root) else {
        return false;
    };
    let mut depth = 0usize;
    for comp in rel_parent.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            _ => return false,
        }
    }
    for comp in link_target.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

fn is_build_target_dir(src_dir: &Path, entry_path: &Path, is_root: bool) -> bool {
    is_root
        || is_regular_file_nofollow(&entry_path.join("CACHEDIR.TAG"))
        || ["Cargo.toml", "pom.xml", "build.sbt", "build.gradle", "build.gradle.kts"]
            .iter()
            .any(|m| is_regular_file_nofollow(&src_dir.join(m)))
}

pub(crate) fn sync_dir_nofollow(
    src_dir: &Path,
    dst_dir: &Path,
    canon_worktree_root: &Path,
    is_root: bool,
    refresh_node_modules: bool,
    copied_files: &mut usize,
) -> io::Result<()> {
    let canon_dst_dir = ensure_worktree_subdir_nofollow(dst_dir, canon_worktree_root)?;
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
        if is_excluded_secret_or_governance_name(&name_lower)
            || (is_root && name_lower.starts_with(".env"))
        {
            continue;
        }

        let src_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || (name_lower == "target"
                && meta.is_dir()
                && is_build_target_dir(src_dir, &src_path, is_root))
        {
            continue;
        }

        let dst_path = canon_dst_dir.join(&name_os);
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
    for dst_entry_res in fs::read_dir(&canon_dst_dir)? {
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
    let src_meta = fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-directory vendor source '{}'",
                src.display()
            ),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        remove_tree_nofollow(dst)?;
        if let Ok(status) = Command::new("/bin/cp").arg("-cR").arg(src).arg(dst).status()
            && status.success()
        {
            scrub_escaping_symlinks_in_tree(dst, canon_worktree_root)?;
            return Ok(());
        }
    }
    copy_vendor_dir_nofollow(src, dst, canon_worktree_root)
}

/// Copy a vendor tree (such as `node_modules`) strictly via `symlink_metadata` and `O_NOFOLLOW`
/// without dereferencing symlinks, preserving valid internal relative symlinks (e.g.
/// `node_modules/.bin/* -> ../pkg/...`) while rejecting all absolute, escaping, dangling, and
/// symlink-chain escapes via post-copy fail-closed scrubbing (`SERAPH-S3-02`, `#70`).
pub(crate) fn copy_vendor_dir_nofollow(
    src: &Path,
    dst: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    let canon_root = fs::canonicalize(canon_worktree_root)?;
    let dst_parent = dst.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid vendor destination path '{}'", dst.display()),
        )
    })?;
    let canon_dst_parent = fs::canonicalize(dst_parent)?;
    if !canon_dst_parent.starts_with(&canon_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "vendor destination '{}' escaped worktree root '{}'",
                dst.display(),
                canon_root.display()
            ),
        ));
    }
    remove_tree_nofollow(dst)?;
    copy_vendor_dir_nofollow_inner(src, dst, &canon_root)?;
    scrub_escaping_symlinks_in_tree(dst, &canon_root)
}

fn copy_vendor_dir_nofollow_inner(
    src_dir: &Path,
    dst_dir: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    let src_meta = fs::symlink_metadata(src_dir)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-directory vendor source '{}'",
                src_dir.display()
            ),
        ));
    }
    let canon_dst_dir = ensure_worktree_subdir_nofollow(dst_dir, canon_worktree_root)?;

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let name_lower = name_os.to_string_lossy().to_ascii_lowercase();
        if is_excluded_secret_or_governance_name(&name_lower) {
            continue;
        }

        let src_path = entry.path();
        let meta = match fs::symlink_metadata(&src_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let ft = meta.file_type();
        let dst_path = canon_dst_dir.join(&name_os);

        if ft.is_symlink() {
            let link_target = match fs::read_link(&src_path) {
                Ok(target) => target,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if is_relative_symlink_lexically_within_root(
                &canon_dst_dir,
                &link_target,
                canon_worktree_root,
            ) {
                if fs::symlink_metadata(&dst_path).is_ok() {
                    remove_tree_nofollow(&dst_path)?;
                }
                symlink(&link_target, &dst_path)?;
            }
        } else if ft.is_dir() {
            copy_vendor_dir_nofollow_inner(&src_path, &dst_path, canon_worktree_root)?;
        } else if ft.is_file() && meta.len() <= MAX_LOCKFILE_BYTES as u64 {
            if let Ok(dm) = fs::symlink_metadata(&dst_path)
                && (dm.file_type().is_symlink() || !dm.file_type().is_file())
            {
                remove_tree_nofollow(&dst_path)?;
            }
            copy_regular_file_nofollow(&src_path, &dst_path, meta.permissions().mode())?;
        }
    }
    Ok(())
}

/// Walk a cloned or copied vendor tree strictly via `symlink_metadata`, deleting any escaping,
/// dangling, or non-regular entry to a fixed point and failing closed on ANY metadata/read_dir/
/// remove error (e.g. `0000` chmod'd subdir, `#70`).
pub(crate) fn scrub_escaping_symlinks_in_tree(
    dir: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    let canon_root = fs::canonicalize(canon_worktree_root)?;
    for _ in 0..MAX_SCRUB_PASSES {
        if scrub_escaping_symlinks_pass(dir, &canon_root)? == 0 {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "vendor symlink scrub in '{}' failed to converge within {MAX_SCRUB_PASSES} passes",
            dir.display()
        ),
    ))
}

fn scrub_escaping_symlinks_pass(dir: &Path, canon_worktree_root: &Path) -> io::Result<usize> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        remove_tree_nofollow(dir)?;
        return Ok(1);
    }
    let canon_dir = fs::canonicalize(dir)?;
    if !canon_dir.starts_with(canon_worktree_root) {
        remove_tree_nofollow(dir)?;
        return Ok(1);
    }

    let mut removed = 0usize;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let em = fs::symlink_metadata(&entry_path)?;
        let ft = em.file_type();
        if ft.is_symlink() {
            let allow_internal = match fs::read_link(&entry_path) {
                Ok(link_target)
                    if is_relative_symlink_lexically_within_root(
                        &canon_dir,
                        &link_target,
                        canon_worktree_root,
                    ) =>
                {
                    fs::canonicalize(&entry_path)
                        .map(|canon_target| canon_target.starts_with(canon_worktree_root))
                        .unwrap_or(false)
                }
                _ => false,
            };
            if !allow_internal {
                fs::remove_file(&entry_path)?;
                removed += 1;
            }
        } else if ft.is_dir() {
            removed += scrub_escaping_symlinks_pass(&entry_path, canon_worktree_root)?;
        } else if !ft.is_file() {
            fs::remove_file(&entry_path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn files_byte_equal(a: &mut fs::File, b: &mut fs::File) -> io::Result<bool> {
    let (mut ba, mut bb) = ([0u8; 8192], [0u8; 8192]);
    loop {
        let na = a.read(&mut ba)?;
        if na == 0 {
            return Ok(b.read(&mut bb[..1])? == 0);
        }
        let mut off = 0;
        while off < na {
            let nb = b.read(&mut bb[off..na])?;
            if nb == 0 { return Ok(false); }
            off += nb;
        }
        if ba[..na] != bb[..na] { return Ok(false); }
    }
}

fn copy_regular_file_nofollow(src: &Path, dst: &Path, src_mode: u32) -> io::Result<()> {
    let mut r_opts = OpenOptions::new();
    r_opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut reader = r_opts.open(src)?;
    let r_meta = reader.metadata()?;
    if !r_meta.file_type().is_file() {
        return Ok(());
    }
    let mode = if (src_mode & 0o111) != 0 { 0o700 } else { 0o600 };
    if let Ok(mut existing) = r_opts.open(dst)
        && let Ok(d_meta) = existing.metadata()
        && d_meta.file_type().is_file()
        && d_meta.len() == r_meta.len()
        && files_byte_equal(&mut reader, &mut existing).unwrap_or(false)
    {
        if (d_meta.permissions().mode() & 0o777) != mode {
            let _ = existing.set_permissions(fs::Permissions::from_mode(mode));
        }
        return Ok(());
    }
    reader.seek(io::SeekFrom::Start(0))?;
    let mut w_opts = OpenOptions::new();
    w_opts.write(true).create(true).truncate(true).mode(mode).custom_flags(libc::O_NOFOLLOW);
    let mut writer = w_opts.open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    let _ = writer.set_permissions(fs::Permissions::from_mode(mode));
    Ok(())
}
