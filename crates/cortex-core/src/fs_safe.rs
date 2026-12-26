//! Canonical `O_NOFOLLOW | O_NONBLOCK` filesystem primitives for CORTEX-OS (`DC-5`).
//!
//! Provides a single source of truth for symlink-chain verification, bounded regular-file
//! opening/reading, `0700` directory creation, and atomic `0600` temp-file + rename writes
//! across `cortex-core`, `cortex-admin`, and `cortex-cli`.

#![forbid(unsafe_code)]

use crate::ipc_auth::fill_os_csprng_bytes;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Return `true` only for macOS's standard OS-level root symlinks
/// (`/tmp -> private/tmp`, `/var -> private/var`, `/etc -> private/etc`).
#[cfg(target_os = "macos")]
pub fn is_macos_os_root_symlink(path: &Path) -> bool {
    let expected = match path.to_str() {
        Some("/tmp") => "private/tmp",
        Some("/var") => "private/var",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
}

#[cfg(not(target_os = "macos"))]
pub fn is_macos_os_root_symlink(_path: &Path) -> bool {
    false
}

/// Walk EVERY component of `path` from root to leaf via `symlink_metadata`, rejecting any
/// symlink component (except macOS OS root symlinks `/tmp`, `/var`, `/etc`) or symlink loop
/// (`ELOOP`) with a `POLICY_TAMPER_DETECTED` error.
pub fn verify_no_symlink_chain_full(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("POLICY_TAMPER_DETECTED: empty path".to_string());
    }
    let mut acc = PathBuf::new();
    for comp in path.components() {
        acc.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_os_root_symlink(&acc) {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked path component `{}`",
                        acc.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    acc.display()
                ));
            }
            Err(_) => {}
        }
    }
    if !is_macos_os_root_symlink(path)
        && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked path `{}`",
            path.display()
        ));
    }
    Ok(())
}

/// Verify a relative chain of directory segments under `root` via `symlink_metadata`.
/// Returns `Ok(None)` if any segment does not exist, `Ok(Some(resolved))` if every segment
/// is a real non-symlink directory, or `Err(PermissionDenied)` on any symlink or non-directory.
pub fn verify_dir_chain_nofollow(root: &Path, rel_segments: &[&str]) -> io::Result<Option<PathBuf>> {
    let mut cur = root.to_path_buf();
    for seg in rel_segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked or non-dir path: {}",
                        cur.display()
                    ),
                ));
            }
            Ok(_) => {}
        }
    }
    Ok(Some(cur))
}

/// If `path` exists (via `symlink_metadata`), verify it is not a symlink, matches `expect_dir`
/// (directory vs regular file), and is owned by `expected_uid`. Missing paths return `Ok(())`;
/// all non-`NotFound` metadata errors propagate fail-closed.
pub fn verify_path_euid_if_exists(
    path: &Path,
    expected_uid: u32,
    expect_dir: bool,
    label: &str,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let perm_err = |detail: String| io::Error::new(io::ErrorKind::PermissionDenied, detail);
    if meta.file_type().is_symlink() {
        return Err(perm_err(format!(
            "POLICY_TAMPER_DETECTED: {label} must not be a symlink: {}",
            path.display()
        )));
    }
    let valid_kind = if expect_dir {
        meta.is_dir()
    } else {
        meta.file_type().is_file()
    };
    if !valid_kind {
        let expected_kind = if expect_dir {
            "a real directory"
        } else {
            "a regular file"
        };
        return Err(perm_err(format!(
            "POLICY_TAMPER_DETECTED: {label} must be {expected_kind}: {}",
            path.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(perm_err(format!(
            "POLICY_TAMPER_DETECTED: {label} UID mismatch (expected {expected_uid}, got {}): {}",
            meta.uid(),
            path.display()
        )));
    }
    Ok(())
}

/// Open a regular file strictly via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, rejecting FIFOs,
/// sockets, devices, directories, and symlinks (`ELOOP` preserved on symlink leaf).
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing non-regular file (FIFO/socket/device/dir): {}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

/// Read up to `max_bytes` from a regular file strictly via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`.
pub fn read_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut file = open_read_nofollow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} bytes limit: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file read exceeded {max_bytes} bytes limit: {}",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Read up to `max_bytes` of valid UTF-8 text from a regular file strictly via
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`.
pub fn read_to_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    let bytes = read_bytes_nofollow(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-UTF8 file: {}", path.display()),
        )
    })
}

/// Ensure `dir` and every ancestor component exist as real (`!is_symlink`) directories,
/// creating missing components with `mode` and rejecting any symlinked or `..` component.
pub fn create_dir_mode_nofollow(dir: &Path, mode: u32) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: refusing parent traversal in directory path: {}",
                        dir.display()
                    ),
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if is_macos_os_root_symlink(&cur) {
                                continue;
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "POLICY_TAMPER_DETECTED: refusing symlinked directory component: {}",
                                    cur.display()
                                ),
                            ));
                        }
                        if !meta.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "POLICY_TAMPER_DETECTED: refusing non-directory component: {}",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::DirBuilder::new().mode(mode).create(&cur)?;
                        let created = fs::symlink_metadata(&cur)?;
                        if created.file_type().is_symlink() || !created.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "POLICY_TAMPER_DETECTED: created directory failed verification: {}",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(())
}

/// Ensure `dir` exists as a non-symlink directory with owner-only `0o700` permissions,
/// rejecting any symlinked ancestor or leaf component.
pub fn create_dir_0700_nofollow(dir: &Path) -> io::Result<()> {
    create_dir_mode_nofollow(dir, 0o700)?;
    if !dir.as_os_str().is_empty() && dir != Path::new(".") {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn generate_tmp_suffix() -> String {
    let mut bytes = [0u8; 8];
    if fill_os_csprng_bytes(&mut bytes).is_ok() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(16);
        for &b in &bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    } else {
        format!("{:016x}", std::process::id() as u64)
    }
}

/// Atomically write `bytes` to `path` via a CSPRNG temp file (`O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_NONBLOCK`, `file_mode`) + `sync_all` + `rename`, ensuring parent directories with `dir_mode`
/// and verifying zero symlink components across the full path chain.
pub fn write_atomic_nofollow_mode(
    path: &Path,
    bytes: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> io::Result<()> {
    verify_no_symlink_chain_full(path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        create_dir_mode_nofollow(parent, dir_mode)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: refusing to write non-regular file: {}",
                path.display()
            ),
        ));
    }

    let tmp_path = parent.join(format!(
        ".cortex-fs-{}-{}.tmp",
        std::process::id(),
        generate_tmp_suffix()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(file_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    {
        let mut f = opts.open(&tmp_path)?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: refusing to replace non-regular file: {}",
                path.display()
            ),
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Atomically write `bytes` to `path` (`0o600` file, `0o700` created parents) via
/// `O_NOFOLLOW | O_NONBLOCK` temp-file + `sync_all` + `rename`.
pub fn write_atomic_nofollow_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_nofollow_mode(path, bytes, 0o600, 0o700)
}

/// Create a brand-new regular file exclusively at `path` via `O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_NONBLOCK` (`file_mode`), verifying ancestor symlink chains, creating missing parent
/// directories via `create_dir_mode_nofollow`, checking post-open `fstat` (`is_file && uid ==
/// euid && nlink == 1`), calling `sync_all`, and refusing to overwrite any existing file
/// (`ErrorKind::AlreadyExists`) or follow any symlink (`ErrorKind::PermissionDenied`).
pub fn write_new_nofollow_mode(
    path: &Path,
    bytes: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> io::Result<()> {
    verify_no_symlink_chain_full(path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        create_dir_mode_nofollow(parent, dir_mode)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing to write non-regular file: {}",
                    path.display()
                ),
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("refusing to overwrite existing file: {}", path.display()),
        ));
    }

    let expected_uid = crate::ipc_auth::current_euid();
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(file_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(path);
            return Err(e);
        }
    };
    if !meta.file_type().is_file() || meta.uid() != expected_uid || meta.nlink() != 1 {
        let _ = fs::remove_file(path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: post-open fstat invariant failed on `{}`",
                path.display()
            ),
        ));
    }
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    if let Ok(dir_fd) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn fs_safe_roundtrip_and_symlink_rejections() {
        let base = std::env::temp_dir().join(format!("cx-fs-safe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("secure_dir");
        create_dir_0700_nofollow(&dir).expect("create 0700 dir");
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);

        let target = dir.join("secret.txt");
        write_atomic_nofollow_0600(&target, b"hello cortex").expect("atomic 0600 write");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_to_string_nofollow(&target, 64).unwrap(), "hello cortex");
        assert!(read_to_string_nofollow(&target, 4).is_err());

        // Symlinked leaf rejected on read and write
        let link_file = dir.join("link.txt");
        symlink(&target, &link_file).unwrap();
        assert!(open_read_nofollow(&link_file).is_err());
        assert!(write_atomic_nofollow_0600(&link_file, b"nope").is_err());
        assert!(verify_no_symlink_chain_full(&link_file).is_err());

        // Symlinked ancestor rejected
        let link_dir = base.join("link_dir");
        symlink(&dir, &link_dir).unwrap();
        let through_link = link_dir.join("child.txt");
        assert!(verify_no_symlink_chain_full(&through_link).is_err());
        assert!(write_atomic_nofollow_0600(&through_link, b"nope").is_err());
        assert!(create_dir_0700_nofollow(&link_dir.join("nested")).is_err());

        // Exclusive create_new writer refuses overwriting existing files and symlinks.
        let exclusive = dir.join("exclusive.md");
        write_new_nofollow_mode(&exclusive, b"original", 0o644, 0o755).expect("exclusive create");
        assert_eq!(fs::metadata(&exclusive).unwrap().permissions().mode() & 0o777, 0o644);
        let err_exists = write_new_nofollow_mode(&exclusive, b"overwrite", 0o644, 0o755).unwrap_err();
        assert_eq!(err_exists.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&exclusive).unwrap(), b"original");
        let err_sym = write_new_nofollow_mode(&link_file, b"nope", 0o644, 0o755).unwrap_err();
        assert_eq!(err_sym.kind(), io::ErrorKind::PermissionDenied);
        let err_anc = write_new_nofollow_mode(&through_link, b"nope", 0o644, 0o755).unwrap_err();
        assert_eq!(err_anc.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&base);
    }
}
