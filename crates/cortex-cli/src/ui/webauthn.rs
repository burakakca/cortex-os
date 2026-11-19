//! Pure-Rust WebAuthn Level 2 assertion verifier (`UP & UV`, `rpIdHash`, monotonic `signCount`,
//! `clientDataJSON`), RFC 4648 base64url codec, and `0600` `O_NOFOLLOW` credential store.

#![forbid(unsafe_code)]

use crate::ipc::{constant_time_eq, current_euid};
use cortex_core::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_WEBAUTHN_STORE_BYTES: usize = 256 * 1024;
const MAX_PEM_KEY_BYTES: usize = 16 * 1024;
pub const TEST_WEBAUTHN_PUBKEY_PREFIX: &str = "test-blake3-webauthn-v1:";
pub const WEBAUTHN_FLAG_UP: u8 = 0x01;
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;

static OPENSSL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredentialRecord {
    pub credential_id_b64u: String,
    pub rp_id: String,
    pub label: String,
    pub public_key: String,
    pub sign_count: u32,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertionPayload {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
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
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn save_webauthn_credentials_0600_nofollow(
    path: &Path,
    creds: &[WebAuthnCredentialRecord],
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "credential store missing parent")
    })?;
    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

    let json = serde_json::to_vec_pretty(creds)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let seq = OPENSSL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".webauthn.tmp.{}.{seq}", std::process::id()));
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

fn parse_32_hex_key(hex_str: &str) -> Result<[u8; 32], String> {
    let t = hex_str.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("test-blake3-webauthn-v1 key must be 64 hex characters".to_string());
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in t.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Deterministic `test-blake3-webauthn-v1` assertion signer for hermetic unit/integration tests.
pub fn sign_test_webauthn_assertion(
    key_hex: &str,
    authenticator_data: &[u8],
    client_data_json: &[u8],
) -> Result<String, String> {
    let key = parse_32_hex_key(key_hex)?;
    let cd_hash = sha256_bytes(client_data_json);
    let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&cd_hash);
    let mac = blake3::keyed_hash(&key, &signed);
    Ok(base64url_encode(mac.as_bytes()))
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn verify_openssl_pem_signature(
    pem_pubkey: &str,
    signed_data: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    if pem_pubkey.len() > MAX_PEM_KEY_BYTES || !pem_pubkey.contains("-----BEGIN PUBLIC KEY-----") {
        return Err("malformed PEM public key".to_string());
    }
    let seq = OPENSSL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let pem_path = std::env::temp_dir().join(format!("cx_wa_pem_{pid}_{seq}.pem"));
    let sig_path = std::env::temp_dir().join(format!("cx_wa_sig_{pid}_{seq}.bin"));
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
        return Err(format!("WebAuthn OpenSSL signature verification failed: {}", err_txt.trim()));
    }
    Ok(())
}

/// Verify a WebAuthn Level 2 `navigator.credentials.get` assertion against `cred`, checking:
/// - `clientDataJSON`: `type == "webauthn.get"`, `challenge`, and `origin`
/// - `authenticatorData`: `rpIdHash == SHA-256(rpId)`, `UP (0x01)` & `UV (0x04)`, monotonic `signCount`
/// - signature over `authenticatorData || SHA-256(clientDataJSON)`
pub fn verify_webauthn_assertion(
    assertion: &WebAuthnAssertionPayload,
    cred: &mut WebAuthnCredentialRecord,
    expected_challenge: &str,
    expected_rp_id: &str,
    expected_origins: &[&str],
) -> Result<u32, String> {
    if assertion.credential_id.trim() != cred.credential_id_b64u {
        return Err("WebAuthn credential_id mismatch".to_string());
    }
    if cred.rp_id != expected_rp_id {
        return Err("WebAuthn credential rp_id mismatch".to_string());
    }

    let client_data_bytes = base64url_decode(&assertion.client_data_json)?;
    let client_data: ClientDataJson = serde_json::from_slice(&client_data_bytes)
        .map_err(|e| format!("invalid clientDataJSON: {e}"))?;
    if client_data.kind != "webauthn.get" {
        return Err(format!("unexpected WebAuthn clientData.type: {}", client_data.kind));
    }

    let expected_b64u = base64url_encode(expected_challenge.as_bytes());
    let challenge_ok = constant_time_eq(client_data.challenge.as_bytes(), expected_challenge.as_bytes())
        || constant_time_eq(client_data.challenge.as_bytes(), expected_b64u.as_bytes());
    if expected_challenge.trim().is_empty() || !challenge_ok {
        return Err("WebAuthn clientData.challenge mismatch".to_string());
    }

    if !expected_origins.iter().any(|o| *o == client_data.origin) {
        return Err(format!("WebAuthn origin '{}' rejected", client_data.origin));
    }

    let auth_data = base64url_decode(&assertion.authenticator_data)?;
    if auth_data.len() < 37 {
        return Err(format!(
            "WebAuthn authenticatorData too short ({} < 37)",
            auth_data.len()
        ));
    }
    let expected_rp_hash = sha256_bytes(expected_rp_id.as_bytes());
    if !constant_time_eq(&auth_data[..32], &expected_rp_hash) {
        return Err("WebAuthn rpIdHash mismatch".to_string());
    }

    let flags = auth_data[32];
    if (flags & WEBAUTHN_FLAG_UP) == 0 {
        return Err("WebAuthn UP (User Present) flag missing".to_string());
    }
    if (flags & WEBAUTHN_FLAG_UV) == 0 {
        return Err("WebAuthn UV (User Verified) flag missing".to_string());
    }

    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (cred.sign_count > 0 || sign_count > 0) && sign_count <= cred.sign_count {
        return Err(format!(
            "WebAuthn non-monotonic signCount ({} <= {})",
            sign_count, cred.sign_count
        ));
    }

    let cd_hash = sha256_bytes(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&cd_hash);

    let sig_bytes = base64url_decode(&assertion.signature)?;
    if let Some(hex_key) = cred.public_key.strip_prefix(TEST_WEBAUTHN_PUBKEY_PREFIX) {
        let key = parse_32_hex_key(hex_key)?;
        let expected_mac = blake3::keyed_hash(&key, &signed_data);
        if !constant_time_eq(&sig_bytes, expected_mac.as_bytes()) {
            return Err("WebAuthn test-blake3 signature verification failed".to_string());
        }
    } else if cred.public_key.contains("-----BEGIN PUBLIC KEY-----") {
        verify_openssl_pem_signature(&cred.public_key, &signed_data, &sig_bytes)?;
    } else {
        return Err("unsupported WebAuthn public_key format".to_string());
    }

    cred.sign_count = sign_count;
    Ok(sign_count)
}

/// Load `0600` credential store, verify the assertion against matching `credential_id`,
/// and persist the updated monotonic `signCount`.
pub fn verify_webauthn_against_store(
    store_path: &Path,
    assertion_json: &str,
    expected_challenge: &str,
    expected_rp_id: &str,
    expected_origins: &[&str],
) -> Result<(String, u32), String> {
    let assertion: WebAuthnAssertionPayload = serde_json::from_str(assertion_json)
        .map_err(|e| format!("invalid WebAuthn assertion JSON: {e}"))?;
    let mut creds = load_webauthn_credentials_nofollow(store_path)
        .map_err(|e| format!("failed loading WebAuthn credential store: {e}"))?;
    let Some(cred) = creds
        .iter_mut()
        .find(|c| c.credential_id_b64u == assertion.credential_id.trim())
    else {
        return Err("unknown WebAuthn credential_id".to_string());
    };
    let new_count = verify_webauthn_assertion(
        &assertion,
        cred,
        expected_challenge,
        expected_rp_id,
        expected_origins,
    )?;
    let label = cred.label.clone();
    save_webauthn_credentials_0600_nofollow(store_path, &creds)
        .map_err(|e| format!("failed saving WebAuthn signCount: {e}"))?;
    Ok((label, new_count))
}
