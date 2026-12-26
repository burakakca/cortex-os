//! Single-use 60-second TTL bootstrap nonce store and `POST /api/auth/bootstrap` handler
//! (`ADR-20261226-64B33E`).

#![forbid(unsafe_code)]

use super::UiSharedState;
use super::parser::{
    is_allowed_optional_referer, is_allowed_sec_fetch_site, is_exact_json_content_type,
    is_exact_matching_origin, write_http_response, write_json_err,
};
use crate::ipc::constant_time_eq;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub const BOOTSTRAP_NONCE_TTL_SECS: u64 = 60;
pub const BOOTSTRAP_NONCE_MAX_FAILURES: u8 = 3;
pub(crate) const BOOTSTRAP_INVALID_CODE: &str = "BOOTSTRAP_NONCE_INVALID";
pub(crate) const BOOTSTRAP_INVALID_MSG: &str = "bootstrap nonce invalid or expired";

struct PendingBootstrapNonce {
    nonce: String,
    issued_at: Instant,
    failed_attempts: u8,
}

/// Atomic single-use, 60-second monotonic-TTL, 3-strike lockout store for the startup bootstrap
/// nonce. Intentionally does NOT derive `Debug` so secret material never reaches debug logs.
pub(crate) struct BootstrapNonceStore {
    slot: Mutex<Option<PendingBootstrapNonce>>,
}

impl BootstrapNonceStore {
    pub(crate) fn new(nonce: String, now: Instant) -> Self {
        Self {
            slot: Mutex::new(Some(PendingBootstrapNonce {
                nonce,
                issued_at: now,
                failed_attempts: 0,
            })),
        }
    }

    /// Attempt to exchange `submitted_nonce` at monotonic instant `now`.
    ///
    /// - Returns `true` strictly once on exact constant-time match within the 60s TTL, atomically
    ///   burning the slot immediately.
    /// - Returns `false` when already burned, expired (`>= 60s`), mismatched, or mutex-poisoned.
    /// - Permanently burns the slot after [`BOOTSTRAP_NONCE_MAX_FAILURES`] wrong submissions.
    pub(crate) fn exchange_at(&self, submitted_nonce: &str, now: Instant) -> bool {
        let Ok(mut guard) = self.slot.lock() else {
            return false;
        };
        let Some(entry) = guard.as_mut() else {
            return false;
        };
        if now.saturating_duration_since(entry.issued_at)
            >= Duration::from_secs(BOOTSTRAP_NONCE_TTL_SECS)
        {
            *guard = None;
            return false;
        }
        if constant_time_eq(submitted_nonce.as_bytes(), entry.nonce.as_bytes()) {
            *guard = None;
            return true;
        }
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        if entry.failed_attempts >= BOOTSTRAP_NONCE_MAX_FAILURES {
            *guard = None;
        }
        false
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapExchangeRequest {
    nonce: String,
}

pub(crate) fn is_strict_lowercase_64_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Handle `POST /api/auth/bootstrap` with strict pre-store guard ordering (`ADR-20261226-64B33E`).
pub(crate) async fn handle_bootstrap_post(
    stream: &mut TcpStream,
    headers: &HashMap<String, String>,
    body: &[u8],
    shared: &UiSharedState,
) {
    let host = headers.get("host").map(String::as_str);
    let origin = headers.get("origin").map(String::as_str);
    let referer = headers.get("referer").map(String::as_str);
    let fetch_site = headers.get("sec-fetch-site").map(String::as_str);
    let content_type = headers.get("content-type").map(String::as_str);

    if !is_exact_matching_origin(host, origin, shared.bound_port) {
        write_json_err(
            stream,
            403,
            "Forbidden",
            "FORBIDDEN_ORIGIN",
            "Origin header rejected",
        )
        .await;
        return;
    }
    if !is_allowed_optional_referer(host, referer, shared.bound_port) {
        write_json_err(
            stream,
            403,
            "Forbidden",
            "FORBIDDEN_REFERER",
            "Referer header rejected",
        )
        .await;
        return;
    }
    if !is_allowed_sec_fetch_site(fetch_site, false) {
        write_json_err(
            stream,
            403,
            "Forbidden",
            "FORBIDDEN_FETCH_SITE",
            "Sec-Fetch-Site header rejected",
        )
        .await;
        return;
    }
    if !is_exact_json_content_type(content_type) {
        write_json_err(
            stream,
            415,
            "Unsupported Media Type",
            "UNSUPPORTED_MEDIA_TYPE",
            "Content-Type must be application/json",
        )
        .await;
        return;
    }
    let req = match serde_json::from_slice::<BootstrapExchangeRequest>(body) {
        Ok(r) if is_strict_lowercase_64_hex(&r.nonce) => r,
        _ => {
            write_json_err(
                stream,
                400,
                "Bad Request",
                "BAD_JSON",
                "expected JSON object with 64-character lowercase hex nonce",
            )
            .await;
            return;
        }
    };

    if shared.bootstrap.exchange_at(&req.nonce, Instant::now()) {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "csrf_token": shared.csrf_token,
        }))
        .unwrap_or_default();
        write_http_response(stream, 200, "OK", "application/json", &bytes).await;
    } else {
        write_json_err(
            stream,
            403,
            "Forbidden",
            BOOTSTRAP_INVALID_CODE,
            BOOTSTRAP_INVALID_MSG,
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn bootstrap_nonce_store_enforces_single_use_ttl_3_strike_burn_and_parallel_race() {
        let t0 = Instant::now();
        let valid = "a".repeat(64);
        let wrong = "b".repeat(64);

        // 1. Single-use burn
        let store = BootstrapNonceStore::new(valid.clone(), t0);
        assert!(store.exchange_at(&valid, t0 + Duration::from_secs(1)));
        assert!(!store.exchange_at(&valid, t0 + Duration::from_secs(2)));

        // 2. Monotonic 60s TTL expiry
        let store_ttl = BootstrapNonceStore::new(valid.clone(), t0);
        assert!(!store_ttl.exchange_at(&valid, t0 + Duration::from_secs(BOOTSTRAP_NONCE_TTL_SECS)));
        assert!(!store_ttl.exchange_at(&valid, t0 + Duration::from_secs(1)));

        // 3. 2 wrong attempts still allow valid, 3rd wrong attempt permanently burns
        let store_two = BootstrapNonceStore::new(valid.clone(), t0);
        assert!(!store_two.exchange_at(&wrong, t0));
        assert!(!store_two.exchange_at(&wrong, t0));
        assert!(store_two.exchange_at(&valid, t0));

        let store_three = BootstrapNonceStore::new(valid.clone(), t0);
        assert!(!store_three.exchange_at(&wrong, t0));
        assert!(!store_three.exchange_at(&wrong, t0));
        assert!(!store_three.exchange_at(&wrong, t0));
        assert!(!store_three.exchange_at(&valid, t0));

        // 4. Strict lowercase 64-hex validation rejects uppercase, short, whitespace
        assert!(is_strict_lowercase_64_hex(&valid));
        assert!(!is_strict_lowercase_64_hex(&"A".repeat(64)));
        assert!(!is_strict_lowercase_64_hex(&format!(" {}", "a".repeat(63))));
        assert!(!is_strict_lowercase_64_hex(&"a".repeat(63)));

        // 5. Concurrent 12-thread race proves exact single-use (1 success, 11 failures)
        let race_store = Arc::new(BootstrapNonceStore::new(valid.clone(), t0));
        let barrier = Arc::new(Barrier::new(12));
        let mut handles = Vec::new();
        for _ in 0..12 {
            let s = Arc::clone(&race_store);
            let b = Arc::clone(&barrier);
            let n = valid.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.exchange_at(&n, t0 + Duration::from_secs(5))
            }));
        }
        let ok_count = handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&ok| ok)
            .count();
        assert_eq!(ok_count, 1, "exactly one concurrent caller may redeem the nonce");
    }

    #[test]
    fn header_guards_enforce_exact_origin_referer_sec_fetch_site_and_content_type() {
        assert!(is_exact_matching_origin(
            Some("127.0.0.1:7733"),
            Some("http://127.0.0.1:7733"),
            7733
        ));
        assert!(is_exact_matching_origin(
            Some("[::1]:7733"),
            Some("http://[::1]:7733"),
            7733
        ));
        // Cross-alias mismatch rejected!
        assert!(!is_exact_matching_origin(
            Some("127.0.0.1:7733"),
            Some("http://localhost:7733"),
            7733
        ));
        assert!(!is_exact_matching_origin(
            Some("127.0.0.1:7733"),
            None,
            7733
        ));

        // Optional Referer
        assert!(is_allowed_optional_referer(Some("127.0.0.1:7733"), None, 7733));
        assert!(is_allowed_optional_referer(
            Some("127.0.0.1:7733"),
            Some("http://127.0.0.1:7733/"),
            7733
        ));
        assert!(!is_allowed_optional_referer(
            Some("127.0.0.1:7733"),
            Some(""),
            7733
        ));
        assert!(!is_allowed_optional_referer(
            Some("127.0.0.1:7733"),
            Some("http://127.0.0.1:7733.evil.com/"),
            7733
        ));

        // Sec-Fetch-Site
        assert!(is_allowed_sec_fetch_site(None, false));
        assert!(is_allowed_sec_fetch_site(Some("same-origin"), false));
        assert!(!is_allowed_sec_fetch_site(Some("none"), false));
        assert!(is_allowed_sec_fetch_site(Some("none"), true));
        assert!(!is_allowed_sec_fetch_site(Some("cross-site"), true));
        assert!(!is_allowed_sec_fetch_site(Some("same-site"), true));

        // Content-Type
        assert!(is_exact_json_content_type(Some("application/json")));
        assert!(is_exact_json_content_type(Some(
            "application/json; charset=utf-8"
        )));
        assert!(!is_exact_json_content_type(Some("application/json-patch")));
        assert!(!is_exact_json_content_type(Some("text/plain")));
        assert!(!is_exact_json_content_type(None));
    }
}
