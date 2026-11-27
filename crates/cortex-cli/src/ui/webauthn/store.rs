//! RFC 4648 base64url codec and hardened `0600` `O_NOFOLLOW` WebAuthn credential store (`#6`, `#10`).

#![forbid(unsafe_code)]

use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_WEBAUTHN_STORE_BYTES: usize = 256 * 1024;
const MAX_PEM_KEY_BYTES: usize = 16 * 1024;

/// Pinned absolute system locations for `openssl` (`L13`); ambient `$PATH` is never searched.
pub const TRUSTED_OPENSSL_PATHS: &[&str] = &[
    "/usr/bin/openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
];

/// RAII exclusive OS `flock(LOCK_EX)` guard on the sibling `<store_path>.lock` (`0600`) file (`M13`).
pub struct WebAuthnStoreLock {
    file: File,
}

impl Drop for WebAuthnStoreLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Derive the sibling lockfile path (`<store_path>.lock`, e.g. `webauthn_creds.json.lock`).
pub fn webauthn_lock_path(store_path: &Path) -> PathBuf {
    let mut os = store_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Acquire an exclusive OS `flock(LOCK_EX)` on the `0600` non-symlink sibling lockfile (`M13`).
pub fn acquire_webauthn_store_lock(store_path: &Path) -> io::Result<WebAuthnStoreLock> {
    let euid = current_euid();
    let parent = store_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "credential store missing parent")
    })?;
    let pmeta = fs::symlink_metadata(parent)?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() || pmeta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WebAuthn store parent must be a real non-symlink directory owned by current UID",
        ));
    }

    let lock_path = webauthn_lock_path(store_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WebAuthn store lockfile must be a regular 0600 file owned by current UID",
        ));
    }
    file.lock()?;
    Ok(WebAuthnStoreLock { file })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredentialRecord {
    pub credential_id_b64u: String,
    #[serde(default)]
    pub maintainer_id: String,
    pub rp_id: String,
    pub label: String,
    pub public_key: String,
    pub sign_count: u32,
    pub created_at: String,
}

pub(crate) fn generate_csprng_128_hex() -> io::Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")?;
    let mut bytes = [0u8; 16];
    f.read_exact(&mut bytes)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Encode bytes as unpadded RFC 4648 base64url (`-` and `_`).
pub fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn decode_b64u_char(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(format!("invalid base64url byte: 0x{b:02x}")),
    }
}

/// Decode unpadded or padded RFC 4648 base64url text.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() % 4 == 1 {
        return Err("invalid base64url length (mod 4 == 1)".to_string());
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = decode_b64u_char(bytes[i])? as u32;
        let b = decode_b64u_char(bytes[i + 1])? as u32;
        let c = decode_b64u_char(bytes[i + 2])? as u32;
        let d = decode_b64u_char(bytes[i + 3])? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = decode_b64u_char(bytes[i])? as u32;
        let b = decode_b64u_char(bytes[i + 1])? as u32;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = decode_b64u_char(bytes[i])? as u32;
        let b = decode_b64u_char(bytes[i + 1])? as u32;
        let c = decode_b64u_char(bytes[i + 2])? as u32;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Ok(out)
}

pub fn load_webauthn_credentials_nofollow(path: &Path) -> io::Result<Vec<WebAuthnCredentialRecord>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WebAuthn credential store must be a regular non-symlink file",
                ));
            }
            if meta.uid() != current_euid() || (meta.mode() & 0o077) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WebAuthn credential store must have 0600 permissions owned by current UID",
                ));
            }
        }
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_WEBAUTHN_STORE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebAuthn credential store exceeds 256 KiB cap",
        ));
    }
    let mut raw = String::new();
    (&mut file)
        .take((MAX_WEBAUTHN_STORE_BYTES + 1) as u64)
        .read_to_string(&mut raw)?;
    if raw.len() > MAX_WEBAUTHN_STORE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebAuthn credential store exceeds 256 KiB cap",
        ));
    }
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn save_webauthn_credentials_0600_nofollow(
    path: &Path,
    creds: &[WebAuthnCredentialRecord],
) -> io::Result<()> {
    let euid = current_euid();
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "credential store missing parent")
    })?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WebAuthn store parent must be a real directory (not a symlink)",
                ));
            }
            if meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WebAuthn store parent UID mismatch",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(e) => return Err(e),
    }
    // Verify parent is still non-symlink before tightening permissions (`#6`).
    let post_parent = fs::symlink_metadata(parent)?;
    if post_parent.file_type().is_symlink() || !post_parent.is_dir() || post_parent.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WebAuthn store parent failed non-symlink verification",
        ));
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

    if let Ok(target_meta) = fs::symlink_metadata(path)
        && (target_meta.file_type().is_symlink()
            || !target_meta.file_type().is_file()
            || target_meta.uid() != euid)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing symlinked or foreign-owned WebAuthn store target",
        ));
    }

    let json = serde_json::to_vec_pretty(creds)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let nonce = generate_csprng_128_hex()?;
    let tmp_path = parent.join(format!(".webauthn.tmp.{nonce}"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn validate_trusted_openssl_binary(candidate: &Path) -> io::Result<()> {
    if !candidate.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "openssl binary path must be absolute",
        ));
    }
    let meta = fs::symlink_metadata(candidate)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular non-symlink file", candidate.display()),
        ));
    }
    let euid = current_euid();
    let owner_ok = meta.uid() == 0 || meta.uid() == euid;
    if !owner_ok || (meta.mode() & 0o022) != 0 || (meta.mode() & 0o111) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be executable, owned by root or current UID, and not group/world writable",
                candidate.display()
            ),
        ));
    }
    let parent = candidate.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "openssl binary has no parent")
    })?;
    let pmeta = fs::metadata(parent)?;
    let parent_owner_ok = pmeta.uid() == 0 || pmeta.uid() == euid;
    if !pmeta.is_dir() || !parent_owner_ok || (pmeta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a non-group/world-writable directory owned by root or current UID",
                parent.display()
            ),
        ));
    }
    Ok(())
}

/// Resolve the first verified pinned absolute `openssl` binary (`L13`), never searching `$PATH`.
pub(crate) fn resolve_trusted_openssl_in(candidates: &[&str]) -> io::Result<PathBuf> {
    let mut last_err = None;
    for raw in candidates {
        let p = Path::new(raw);
        match validate_trusted_openssl_binary(p) {
            Ok(()) => return Ok(p.to_path_buf()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no trusted absolute openssl binary found",
        )
    }))
}

pub(crate) fn resolve_trusted_openssl_path() -> io::Result<PathBuf> {
    resolve_trusted_openssl_in(TRUSTED_OPENSSL_PATHS)
}

pub(crate) fn verify_openssl_pem_signature(
    pem_pubkey: &str,
    signed_data: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    if pem_pubkey.len() > MAX_PEM_KEY_BYTES || !pem_pubkey.contains("-----BEGIN PUBLIC KEY-----") {
        return Err("malformed PEM public key".to_string());
    }
    let openssl_bin = resolve_trusted_openssl_path()
        .map_err(|e| format!("failed resolving trusted system openssl binary: {e}"))?;
    let nonce_a = generate_csprng_128_hex()
        .map_err(|e| format!("failed generating CSPRNG temp filename: {e}"))?;
    let nonce_b = generate_csprng_128_hex()
        .map_err(|e| format!("failed generating CSPRNG temp filename: {e}"))?;
    let tmp_dir = std::env::temp_dir();
    let pem_path = tmp_dir.join(format!("cx_wa_pem_{nonce_a}.pem"));
    let sig_path = tmp_dir.join(format!("cx_wa_sig_{nonce_b}.bin"));
    let _g1 = TempFileGuard(pem_path.clone());
    let _g2 = TempFileGuard(sig_path.clone());

    let write_0600 = |p: &Path, bytes: &[u8]| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    write_0600(&pem_path, pem_pubkey.as_bytes())
        .map_err(|e| format!("failed writing temp PEM key: {e}"))?;
    write_0600(&sig_path, sig_bytes)
        .map_err(|e| format!("failed writing temp signature: {e}"))?;

    let mut child = Command::new(&openssl_bin)
        .env("PATH", "/usr/bin:/bin")
        .args(["dgst", "-sha256", "-verify"])
        .arg(&pem_path)
        .arg("-signature")
        .arg(&sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning openssl for WebAuthn verification: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(signed_data)
            .map_err(|e| format!("failed writing signed payload to openssl: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("openssl wait failed: {e}"))?;
    if !out.status.success() {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "WebAuthn OpenSSL signature verification failed: {}",
            err_txt.trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn l13_resolve_trusted_openssl_uses_pinned_absolute_paths_and_rejects_unsafe() {
        let resolved = resolve_trusted_openssl_path().expect("host must have a trusted openssl");
        assert!(resolved.is_absolute());
        assert!(
            TRUSTED_OPENSSL_PATHS.contains(&resolved.to_string_lossy().as_ref()),
            "resolved openssl `{}` must be in TRUSTED_OPENSSL_PATHS",
            resolved.display()
        );

        // Relative PATH binary name MUST be rejected.
        let rel_err = resolve_trusted_openssl_in(&["openssl"]).expect_err("relative path must fail");
        assert_eq!(rel_err.kind(), io::ErrorKind::PermissionDenied);

        // Empty list fails closed.
        let empty_err = resolve_trusted_openssl_in(&[]).expect_err("empty list must fail");
        assert_eq!(empty_err.kind(), io::ErrorKind::NotFound);

        let nonce = generate_csprng_128_hex().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-wa-openssl-{}", &nonce[..12]));
        fs::create_dir_all(&tmp).unwrap();

        // World-writable fake binary MUST be rejected.
        let ww_bin = tmp.join("openssl_ww");
        fs::write(&ww_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_trusted_openssl_binary(&ww_bin).is_err());

        // Symlinked binary MUST be rejected.
        let sym_bin = tmp.join("openssl_sym");
        symlink(&resolved, &sym_bin).unwrap();
        assert!(validate_trusted_openssl_binary(&sym_bin).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn m13_webauthn_lockfile_enforces_0600_and_rejects_symlinks_and_loose_mode() {
        let nonce = generate_csprng_128_hex().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-wa-lock-{}", &nonce[..12]));
        fs::create_dir_all(&tmp).unwrap();
        let store_path = tmp.join("webauthn_creds.json");
        let lock_path = webauthn_lock_path(&store_path);
        assert_eq!(lock_path, tmp.join("webauthn_creds.json.lock"));

        {
            let _guard = acquire_webauthn_store_lock(&store_path).expect("acquire 0600 flock");
            let meta = fs::symlink_metadata(&lock_path).expect("lstat lockfile");
            assert!(!meta.file_type().is_symlink());
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Loose 0644 lockfile MUST fail closed.
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_err = acquire_webauthn_store_lock(&store_path)
            .err()
            .expect("0644 lockfile must fail closed");
        assert_eq!(loose_err.kind(), io::ErrorKind::PermissionDenied);

        // Symlinked lockfile MUST fail closed (O_NOFOLLOW).
        fs::remove_file(&lock_path).unwrap();
        let decoy = tmp.join("decoy");
        fs::write(&decoy, "").unwrap();
        symlink(&decoy, &lock_path).unwrap();
        assert!(acquire_webauthn_store_lock(&store_path).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
