//! Pure-Rust WebAuthn Level 2 assertion verifier (`UP & UV`, `rpIdHash`, monotonic `signCount`,
//! `clientDataJSON` + `crossOrigin` guard, asymmetric OpenSSL PEM verification, and immutable
//! `maintainer_id` binding — `#6`, `#10`).

#![forbid(unsafe_code)]

pub mod store;

pub use store::{
    base64url_decode, base64url_encode, load_webauthn_credentials_nofollow,
    save_webauthn_credentials_0600_nofollow, WebAuthnCredentialRecord,
};

use crate::ipc::constant_time_eq;
use cortex_core::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::path::Path;
use store::verify_openssl_pem_signature;

#[cfg(test)]
pub const TEST_WEBAUTHN_PUBKEY_PREFIX: &str = "test-blake3-webauthn-v1:";
pub const WEBAUTHN_FLAG_UP: u8 = 0x01;
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertionPayload {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebAuthnAssertion {
    pub credential_id: String,
    pub maintainer_id: String,
    pub label: String,
    pub sign_count: u32,
}

#[derive(Debug, Clone, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

/// Strictly validate that `origin` is a loopback HTTP origin (`http://localhost:<port>`,
/// `http://127.0.0.1:<port>`, or `http://[::1]:<port>`) with valid port and no path/userinfo (`#6`).
pub fn is_valid_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed != origin || trimmed.is_empty() {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let port_str = if let Some(p) = rest.strip_prefix("localhost:") {
        p
    } else if let Some(p) = rest.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = rest.strip_prefix("[::1]:") {
        p
    } else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn is_allowed_loopback_rp_id(rp_id: &str) -> bool {
    matches!(rp_id, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
fn parse_32_hex_key(hex_str: &str) -> Result<[u8; 32], String> {
    let t = hex_str.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("symmetric test webauthn key must be 64 hex characters".to_string());
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in t.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Deterministic symmetric assertion signer compiled STRICTLY under `#[cfg(test)]` (`#6`).
#[cfg(test)]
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

/// Verify a WebAuthn Level 2 `navigator.credentials.get` assertion against `cred`, checking:
/// - `clientDataJSON`: `type == "webauthn.get"`, `crossOrigin != true`, `challenge`, loopback `origin`
/// - `authenticatorData`: `rpIdHash == SHA-256(rpId)`, `UP (0x01)` & `UV (0x04)`, monotonic `signCount`
/// - asymmetric OpenSSL PEM signature over `authenticatorData || SHA-256(clientDataJSON)`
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
    if !is_allowed_loopback_rp_id(expected_rp_id) || cred.rp_id != expected_rp_id {
        return Err("WebAuthn credential rp_id mismatch or non-loopback".to_string());
    }

    let client_data_bytes = base64url_decode(&assertion.client_data_json)?;
    let client_data: ClientDataJson = serde_json::from_slice(&client_data_bytes)
        .map_err(|e| format!("invalid clientDataJSON: {e}"))?;
    if client_data.kind != "webauthn.get" {
        return Err(format!("unexpected WebAuthn clientData.type: {}", client_data.kind));
    }
    if client_data.cross_origin == Some(true) {
        return Err("WebAuthn clientData.crossOrigin=true rejected".to_string());
    }

    let expected_b64u = base64url_encode(expected_challenge.as_bytes());
    let challenge_ok = constant_time_eq(client_data.challenge.as_bytes(), expected_challenge.as_bytes())
        || constant_time_eq(client_data.challenge.as_bytes(), expected_b64u.as_bytes());
    if expected_challenge.trim().is_empty() || !challenge_ok {
        return Err("WebAuthn clientData.challenge mismatch".to_string());
    }

    if !is_valid_loopback_origin(&client_data.origin)
        || !expected_origins
            .iter()
            .any(|o| is_valid_loopback_origin(o) && *o == client_data.origin)
    {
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
    #[cfg(test)]
    if let Some(hex_key) = cred.public_key.strip_prefix(TEST_WEBAUTHN_PUBKEY_PREFIX) {
        let key = parse_32_hex_key(hex_key)?;
        let expected_mac = blake3::keyed_hash(&key, &signed_data);
        if !constant_time_eq(&sig_bytes, expected_mac.as_bytes()) {
            return Err("WebAuthn symmetric test signature verification failed".to_string());
        }
        cred.sign_count = sign_count;
        return Ok(sign_count);
    }

    if cred.public_key.contains("-----BEGIN PUBLIC KEY-----") {
        verify_openssl_pem_signature(&cred.public_key, &signed_data, &sig_bytes)?;
    } else {
        return Err("unsupported WebAuthn public_key format (asymmetric PEM required)".to_string());
    }

    cred.sign_count = sign_count;
    Ok(sign_count)
}

/// Load `0600` credential store, verify the assertion against matching `credential_id` with
/// immutable `maintainer_id`, and persist the updated monotonic `signCount`.
pub fn verify_webauthn_against_store(
    store_path: &Path,
    assertion_json: &str,
    expected_challenge: &str,
    expected_rp_id: &str,
    expected_origins: &[&str],
) -> Result<VerifiedWebAuthnAssertion, String> {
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
    let bound_maintainer = cred.maintainer_id.trim().to_string();
    if bound_maintainer.is_empty() {
        return Err("WebAuthn credential missing immutable maintainer_id binding".to_string());
    }
    let new_count = verify_webauthn_assertion(
        &assertion,
        cred,
        expected_challenge,
        expected_rp_id,
        expected_origins,
    )?;
    let verified = VerifiedWebAuthnAssertion {
        credential_id: cred.credential_id_b64u.clone(),
        maintainer_id: bound_maintainer,
        label: cred.label.clone(),
        sign_count: new_count,
    };
    save_webauthn_credentials_0600_nofollow(store_path, &creds)
        .map_err(|e| format!("failed saving WebAuthn signCount: {e}"))?;
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_origin_and_cross_origin_guards_work() {
        assert!(is_valid_loopback_origin("http://localhost:8080"));
        assert!(is_valid_loopback_origin("http://127.0.0.1:4321"));
        assert!(is_valid_loopback_origin("http://[::1]:9000"));
        assert!(!is_valid_loopback_origin("https://evil.example:8080"));
        assert!(!is_valid_loopback_origin("http://localhost:8080/path"));
        assert!(!is_valid_loopback_origin("http://localhost:0"));
        assert!(!is_valid_loopback_origin("http://user@localhost:8080"));

        let key_hex = "11".repeat(32);
        let mut cred = WebAuthnCredentialRecord {
            credential_id_b64u: "cred-1".into(),
            maintainer_id: "alice".into(),
            rp_id: "localhost".into(),
            label: "Alice Key".into(),
            public_key: format!("{TEST_WEBAUTHN_PUBKEY_PREFIX}{key_hex}"),
            sign_count: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        let cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": base64url_encode(b"ch-1"),
            "origin": "http://localhost:8080",
            "crossOrigin": true
        })
        .to_string();
        let mut auth = Vec::from(sha256_bytes(b"localhost"));
        auth.push(WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
        auth.extend_from_slice(&2u32.to_be_bytes());
        let sig = sign_test_webauthn_assertion(&key_hex, &auth, cd.as_bytes()).unwrap();
        let err = verify_webauthn_assertion(
            &WebAuthnAssertionPayload {
                credential_id: "cred-1".into(),
                client_data_json: base64url_encode(cd.as_bytes()),
                authenticator_data: base64url_encode(&auth),
                signature: sig,
            },
            &mut cred,
            "ch-1",
            "localhost",
            &["http://localhost:8080"],
        )
        .expect_err("crossOrigin=true must fail");
        assert!(err.contains("crossOrigin"));
    }
}
