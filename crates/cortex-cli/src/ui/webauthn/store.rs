//! RFC 4648 base64url codec and hardened `0600` `O_NOFOLLOW` WebAuthn credential store (`#6`, `#10`).

#![forbid(unsafe_code)]

use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_WEBAUTHN_STORE_BYTES: usize = 256 * 1024;
const MAX_PEM_KEY_BYTES: usize = 16 * 1024;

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

pub(crate) fn verify_openssl_pem_signature(
    pem_pubkey: &str,
    signed_data: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    if pem_pubkey.len() > MAX_PEM_KEY_BYTES || !pem_pubkey.contains("-----BEGIN PUBLIC KEY-----") {
        return Err("malformed PEM public key".to_string());
    }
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

    let mut child = Command::new("openssl")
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
