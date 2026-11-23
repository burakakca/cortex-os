//! Zero-CDN loopback-only web admin UI (`cortex ui`) and WebAuthn Level 2 assertion verifier.

#![forbid(unsafe_code)]

pub mod assets;
pub mod http;
pub mod webauthn;

pub use http::{
    start_ui_server, validate_loopback_bind_addr, MAX_ACTIVE_UI_CONNECTIONS,
    MAX_HTTP_REQUEST_BYTES, STRICT_CSP_HEADER, UiServerConfig, UiServerHandle,
};
#[cfg(test)]
pub use webauthn::{sign_test_webauthn_assertion, TEST_WEBAUTHN_PUBKEY_PREFIX};
pub use webauthn::{
    base64url_decode, base64url_encode, is_valid_loopback_origin,
    load_webauthn_credentials_nofollow, save_webauthn_credentials_0600_nofollow,
    verify_webauthn_against_store, verify_webauthn_assertion, VerifiedWebAuthnAssertion,
    WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV, WebAuthnAssertionPayload, WebAuthnCredentialRecord,
};
