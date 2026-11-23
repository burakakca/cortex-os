//! `O_NOFOLLOW` + `BLAKE3` Trusted Sandbox Asset Materialization & Path Verification
//! (`MP-V33-01`, `SERAPH-S3-01`, `SERAPH-S3-02`).

#![forbid(unsafe_code)]

use super::embedded_profiles::{EMBEDDED_LINUX_SANDBOX_SCRIPT, EMBEDDED_MACOS_SEATBELT_PROFILE};
use crate::ipc::current_euid;
use cortex_core::ipc_auth::constant_time_eq;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) fn is_regular_file_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

/// Remove a file, symlink, or directory tree without EVER traversing symlinks (`SERAPH-S3-02`).
pub(crate) fn remove_tree_nofollow(target: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return fs::remove_file(target);
    }
    for entry_res in fs::read_dir(target)? {
        let entry = entry_res?;
        remove_tree_nofollow(&entry.path())?;
    }
    fs::remove_dir(target)
}

pub(crate) fn read_nofollow_bytes_exact_cap(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing non-regular file",
        ));
    }
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    (&mut f).take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds expected cap",
        ));
    }
    Ok(buf)
}

/// Materialize `BLAKE3`-verified `0600`/`0700` `O_NOFOLLOW` copies of the embedded macOS Seatbelt
/// profile and Linux `bwrap` sandbox script inside trusted `0700` `<cortex_home>/sandbox/`.
pub fn materialize_trusted_sandbox_assets(cortex_home: &Path) -> io::Result<(PathBuf, PathBuf)> {
    match fs::symlink_metadata(cortex_home) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked CORTEX_HOME directory '{}'",
                    cortex_home.display()
                ),
            ));
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("CORTEX_HOME '{}' is not a directory", cortex_home.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cortex_home)?;
        }
        Err(e) => return Err(e),
    }

    let canon_cortex_home = fs::canonicalize(cortex_home)?;
    let sandbox_dir = canon_cortex_home.join("sandbox");
    match fs::symlink_metadata(&sandbox_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked sandbox asset directory '{}'",
                    sandbox_dir.display()
                ),
            ));
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox asset path '{}' is not a directory",
                    sandbox_dir.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&sandbox_dir)?;
        }
        Err(e) => return Err(e),
    }
    fs::set_permissions(&sandbox_dir, fs::Permissions::from_mode(0o700))?;
    let sb_meta = fs::symlink_metadata(&sandbox_dir)?;
    let euid = current_euid();
    if sb_meta.uid() != euid || (sb_meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "trusted sandbox asset directory '{}' failed UID or 0700 mode check",
                sandbox_dir.display()
            ),
        ));
    }
    let canon_sandbox_dir = fs::canonicalize(&sandbox_dir)?;
    if !canon_sandbox_dir.starts_with(&canon_cortex_home) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sandbox asset directory '{}' escaped CORTEX_HOME '{}'",
                canon_sandbox_dir.display(),
                canon_cortex_home.display()
            ),
        ));
    }

    let seatbelt_path = write_and_verify_trusted_asset_nofollow(
        &canon_sandbox_dir,
        "scip-macos-seatbelt.sb",
        EMBEDDED_MACOS_SEATBELT_PROFILE.as_bytes(),
        0o600,
    )?;
    let linux_script_path = write_and_verify_trusted_asset_nofollow(
        &canon_sandbox_dir,
        "cortex-scip-linux-sandbox.sh",
        EMBEDDED_LINUX_SANDBOX_SCRIPT.as_bytes(),
        0o700,
    )?;
    Ok((seatbelt_path, linux_script_path))
}

fn write_and_verify_trusted_asset_nofollow(
    dir: &Path,
    filename: &str,
    expected_bytes: &[u8],
    mode: u32,
) -> io::Result<PathBuf> {
    let euid = current_euid();
    let expected_hash = blake3::hash(expected_bytes);
    let target_path = dir.join(filename);

    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && meta.uid() == euid
            && (meta.mode() & 0o777) == mode
            && meta.len() == expected_bytes.len() as u64
            && let Ok(actual) = read_nofollow_bytes_exact_cap(&target_path, expected_bytes.len())
            && constant_time_eq(blake3::hash(&actual).as_bytes(), expected_hash.as_bytes())
        {
            return Ok(target_path);
        }
        remove_tree_nofollow(&target_path)?;
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_path = dir.join(format!(".tmp-{filename}-{}-{}", std::process::id(), &nonce[..12]));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(expected_bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    let v_meta = fs::symlink_metadata(&target_path)?;
    if v_meta.file_type().is_symlink()
        || !v_meta.file_type().is_file()
        || v_meta.uid() != euid
        || (v_meta.mode() & 0o077) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "materialized sandbox asset '{}' failed post-write metadata verification",
                target_path.display()
            ),
        ));
    }
    let verified_bytes = read_nofollow_bytes_exact_cap(&target_path, expected_bytes.len())?;
    let verified_hash = blake3::hash(&verified_bytes);
    if !constant_time_eq(verified_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "materialized sandbox asset '{}' failed BLAKE3 digest verification",
                target_path.display()
            ),
        ));
    }
    Ok(target_path)
}

/// Verify that `file_path` is a regular non-symlink file, contains zero intermediate symlink
/// directory components under `allowed_root`, and canonicalizes strictly within `allowed_root`.
pub fn verify_scip_regular_file_within_root(
    file_path: &Path,
    allowed_root: &Path,
) -> io::Result<PathBuf> {
    let canon_root = fs::canonicalize(allowed_root)?;
    let leaf_meta = fs::symlink_metadata(file_path)?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-regular SCIP file '{}'",
                file_path.display()
            ),
        ));
    }

    let check_prefix = |base: &Path, rel: &Path| -> io::Result<()> {
        let mut cur = base.to_path_buf();
        for comp in rel.components() {
            cur.push(comp);
            let m = fs::symlink_metadata(&cur)?;
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink component '{}' along SCIP file path",
                        cur.display()
                    ),
                ));
            }
        }
        Ok(())
    };
    if let Ok(rel) = file_path.strip_prefix(&canon_root) {
        check_prefix(&canon_root, rel)?;
    } else if let Ok(rel) = file_path.strip_prefix(allowed_root) {
        check_prefix(allowed_root, rel)?;
    }

    let canon_file = fs::canonicalize(file_path)?;
    let canon_meta = fs::symlink_metadata(&canon_file)?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "canonical SCIP path '{}' is not a regular file",
                canon_file.display()
            ),
        ));
    }
    if !canon_file.starts_with(&canon_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SCIP file '{}' escapes allowed root '{}' (resolved '{}')",
                file_path.display(),
                canon_root.display(),
                canon_file.display()
            ),
        ));
    }
    Ok(canon_file)
}
