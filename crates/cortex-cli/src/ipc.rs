//! Hardened `0600` UDS socket activation, kernel peer UID verification, `HELLO` JSON handshake
//! framing, cryptographic workspace namespace derivation, and client RPC transport (§5.2 & §5.3, `AC-01.4`).

#![forbid(unsafe_code)]

pub mod bin_hash_cache;
pub mod client;
pub mod peer_process;
pub mod protocol;
pub mod transport;

pub use client::*;
pub use peer_process::*;
pub use protocol::*;
pub use transport::*;

use crate::runtime_init::active_quant_profile_id;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const PROTOCOL_VERSION: &str = "3.3.0-FINAL";
pub const SCHEMA_VERSION: &str = cortex_core::CORTEX_SCHEMA_VERSION;
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;
pub const SD_LISTEN_FDS_START: RawFd = 3;
/// Read chunk size (`256 KiB`) used when streaming the running binary into BLAKE3 (`HELLO.build_hash`).
pub const BINARY_HASH_READ_BUFFER_BYTES: usize = 256 * 1024;

static BINARY_BUILD_HASH: OnceLock<String> = OnceLock::new();

#[inline]
pub fn current_euid() -> u32 {
    cortex_sys::uid::current_euid()
}

/// Constant-time byte comparison preventing timing side-channels on `ws_cap_token` and `build_hash`.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Stream a file at `path` into `blake3` using [`BINARY_HASH_READ_BUFFER_BYTES`] (`256 KiB`) chunks.
#[cfg(test)]
fn hash_file_blake3(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; BINARY_HASH_READ_BUFFER_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Compute a fresh read-only `blake3` hex digest of the current executable path on disk
/// (`std::env::current_exe()`), WITHOUT mutating the process-lifetime [`BINARY_BUILD_HASH`] cache.
///
/// SECURITY INVARIANT (`DF-314-44`): Strictly diagnostic (distinguishes a rebuilt binary on disk
/// under a stale long-lived `mcp-stdio` process from a stale `cortex serve` daemon) and MUST NEVER
/// be sent in `HELLO.build_hash`.
pub fn compute_current_exe_build_hash() -> Result<String, String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("failed to resolve current executable path: {e}"))?;
    match bin_hash_cache::hash_file_blake3_cached(&exe_path) {
        Ok(digest) => Ok(digest),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(raw) = exe_path.to_str()
                && let Some(stripped) = raw.strip_suffix(" (deleted)")
            {
                return bin_hash_cache::hash_file_blake3_cached(Path::new(stripped)).map_err(|e| {
                    format!(
                        "failed to hash replaced executable `{stripped}` (original `{raw}` unlinked): {e}"
                    )
                });
            }
            Err(format!(
                "failed to hash current executable `{}`: {err}",
                exe_path.display()
            ))
        }
        Err(err) => Err(format!(
            "failed to hash current executable `{}`: {err}",
            exe_path.display()
        )),
    }
}

/// Compute and cache the immutable process-lifetime `blake3` hex digest of the running binary
/// (`HELLO.build_hash`). Never refreshed on disk rebuild so `BUILD_HASH_MISMATCH` stays fail-closed.
pub fn compute_binary_build_hash() -> &'static str {
    BINARY_BUILD_HASH
        .get_or_init(|| {
            if let Ok(digest) = compute_current_exe_build_hash() {
                return digest;
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(PROTOCOL_VERSION.as_bytes());
            hasher.update(active_quant_profile_id().as_bytes());
            hasher.finalize().to_hex().to_string()
        })
        .as_str()
}

/// Fail-closed `egress_mode` selector (§5.3 & §5.4).
#[inline]
pub fn resolve_client_egress_mode(
    env_val: Option<&str>,
    local_endpoint_verified: bool,
) -> &'static str {
    match env_val.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("strictly_local") && local_endpoint_verified => {
            "strictly_local"
        }
        _ => "cloud_llm",
    }
}

/// Strict loopback HTTP(S) URL validator (`H7`, `H9`, `AX-002`): accepts ONLY `http://` or
/// `https://` URLs with no userinfo (`@`), no control characters/whitespace, and a strict loopback
/// host (`localhost`, IPv4 `127.0.0.0/8`, or bracketed IPv6 `[::1]`).
pub fn is_strict_loopback_http_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_open.split_once(']') else {
            return false;
        };
        let port_opt = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (v6_host, port_opt)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(port_s) = port_opt {
        let Ok(port) = port_s.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}

/// Verify an owner-only `0600` local-LLM endpoint attestation config file inside an owner-only
/// `0700` non-symlink parent directory with full ancestor symlink verification (`AX-002`, `H7`).
/// NEVER trusts `CORTEX_HOME` or any egress override env vars.
pub fn verify_local_endpoint_from_config_file(config_path: &Path) -> bool {
    let euid = current_euid();
    if cortex_core::fs_safe::verify_no_symlink_chain_full(config_path).is_err() {
        return false;
    }
    let Some(parent) = config_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return false;
    };
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != euid
        || (parent_meta.mode() & 0o077) != 0
    {
        return false;
    }
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(config_path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.file_type().is_file()
        || meta.uid() != euid
        || (meta.mode() & 0o077) != 0
        || meta.len() > 16 * 1024
    {
        return false;
    }
    let mut buf = Vec::new();
    if (&mut file).take(16 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 16 * 1024 {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf) else {
        return false;
    };
    if val.get("verified").and_then(serde_json::Value::as_bool) != Some(true) {
        return false;
    }
    let Some(endpoint) = val
        .get("endpoint")
        .or_else(|| val.get("url"))
        .or_else(|| val.get("base_url"))
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    is_strict_loopback_http_url(endpoint)
}

/// Detect a verified loopback/local-LLM endpoint configuration for `workspace_root` without ever
/// trusting `CORTEX_HOME` or any egress environment variables (`H7`, `AX-002`). Checks ONLY:
/// 1. `<common_git_dir>/cortex/local_endpoint.json`
/// 2. `$HOME/.cortex/local_endpoint.json`
///
/// Enforces `0700` parent directory + `0600` file + EUID + full `O_NOFOLLOW` ancestor walk.
pub fn verify_local_endpoint_from_config(workspace_root: &Path) -> bool {
    if let Ok((_canon_root, token_path)) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(workspace_root)
        && let Some(cortex_git_dir) = token_path.parent()
    {
        let ws_cfg = cortex_git_dir.join("local_endpoint.json");
        if verify_local_endpoint_from_config_file(&ws_cfg) {
            return true;
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home_cfg = PathBuf::from(home).join(".cortex").join("local_endpoint.json");
        if verify_local_endpoint_from_config_file(&home_cfg) {
            return true;
        }
    }
    false
}

/// Resolve the default UDS socket path (`CORTEX_SOCKET_PATH` -> `$CORTEX_HOME/run/daemon.sock`
/// -> `$HOME/.cortex/run/daemon.sock`).
pub fn resolve_default_socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("CORTEX_SOCKET_PATH")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME")
        && !ch.is_empty()
    {
        return PathBuf::from(ch).join("run").join("daemon.sock");
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".cortex")
            .join("run")
            .join("daemon.sock");
    }
    PathBuf::from("/tmp/cortex-daemon.sock")
}

/// Normalize `_genesis/constitution.yaml` `project_id` into a `proj:<id>` display label.
/// Strictly rejects `ws:` namespace prefixes and `:` sub-namespace injections (`#16`).
pub fn normalize_constitution_project_namespace(raw_pid: &str) -> Option<String> {
    let trimmed = raw_pid.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ws:") {
        return None;
    }
    let body = if lower.starts_with("proj:") {
        &trimmed[5..]
    } else {
        trimmed
    };
    if body.is_empty()
        || body.to_ascii_lowercase().starts_with("ws:")
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(format!("proj:{body}"))
}

/// Derive a deterministic cryptographic workspace namespace from `<common_git_dir>/cortex/ws_cap.token`.
pub fn workspace_namespace_from_token_path(token_path: &Path) -> io::Result<String> {
    let cortex_dir = token_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ws_cap.token path missing .git/cortex parent",
        )
    })?;
    let common_git_dir = cortex_dir.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ws_cap.token path missing common git directory parent",
        )
    })?;
    let canon_common = fs::canonicalize(common_git_dir)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-ns-v3.3:");
    hasher.update(canon_common.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    Ok(format!("ws:{}", &hex.as_str()[..32]))
}

/// Resolve workspace namespace ALWAYS from the cryptographic `common_git_dir` digest (`ws:<blake3>`).
/// Unsigned `_genesis/constitution.yaml` `project_id` MUST NEVER hijack `bound_namespace` (`#16`).
pub fn resolve_logical_workspace_namespace(
    _workspace_root: &Path,
    token_path: &Path,
) -> io::Result<String> {
    workspace_namespace_from_token_path(token_path)
}

/// Check whether a concrete `target_namespace` (e.g., from a SQLite node row) lies strictly inside
/// `bound_namespace` (exact match or `<bound_namespace>::<non-empty>`). Rejects empty strings.
pub fn is_namespace_within_boundary(bound_namespace: &str, target_namespace: &str) -> bool {
    let bound = bound_namespace.trim();
    let target = target_namespace.trim();
    if bound.is_empty() || target.is_empty() {
        return false;
    }
    if target == bound {
        return true;
    }
    let prefix = format!("{bound}::");
    target.starts_with(&prefix) && target.len() > prefix.len()
}

/// Enforce IPC-level BOLA isolation on requested namespaces.
pub fn resolve_authorized_namespace(
    bound_namespace: &str,
    requested: Option<&str>,
) -> Result<String, &'static str> {
    match requested.map(str::trim) {
        None | Some("") => Ok(bound_namespace.to_string()),
        Some(ns) if is_namespace_within_boundary(bound_namespace, ns) => Ok(ns.to_string()),
        Some(_) => Err("requested namespace is outside authenticated workspace boundary"),
    }
}

/// Read an existing `0600` `ws_cap.token` (`O_NOFOLLOW | O_NONBLOCK`, regular file, UID match).
pub fn read_ws_cap_token_file(token_path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(token_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token is not a regular file",
        ));
    }
    if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ws_cap.token failed UID or 0600 mode check",
        ));
    }
    if meta.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token exceeds 256-byte cap",
        ));
    }
    let mut buf = Vec::with_capacity(128);
    (&mut file).take(257).read_to_end(&mut buf)?;
    if buf.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token exceeds 256-byte cap",
        ));
    }
    let raw = std::str::from_utf8(&buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token contains invalid UTF-8 bytes",
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.len() < 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token must be >= 64 hex chars",
        ));
    }
    Ok(trimmed.to_string())
}

/// Provision `<common_git_dir>/cortex/ws_cap.token` (`0600`) with 32 CSPRNG bytes (`64` hex chars).
pub fn ensure_ws_cap_token_at_path(token_path: &Path) -> io::Result<String> {
    if let Ok(existing) = read_ws_cap_token_file(token_path) {
        return Ok(existing);
    }
    let cortex_dir = token_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ws_cap.token path missing parent directory",
        )
    })?;
    if let Ok(meta) = fs::symlink_metadata(cortex_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ".git/cortex must be a real directory",
            ));
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(cortex_dir)?;
    }
    fs::set_permissions(cortex_dir, fs::Permissions::from_mode(0o700))?;
    let token_hex = format!(
        "{}{}",
        crate::xml_envelope::generate_csprng_nonce_128()?,
        crate::xml_envelope::generate_csprng_nonce_128()?
    );
    let tmp_nonce = crate::xml_envelope::generate_csprng_nonce_128()?;
    let tmp_path = cortex_dir.join(format!("ws_cap.token.tmp.{tmp_nonce}"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(token_hex.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, token_path)?;
    read_ws_cap_token_file(token_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_mode_is_strictly_fail_closed_cloud_llm() {
        assert_eq!(resolve_client_egress_mode(None, false), "cloud_llm");
        assert_eq!(resolve_client_egress_mode(None, true), "cloud_llm");
        assert_eq!(resolve_client_egress_mode(Some(""), true), "cloud_llm");
        assert_eq!(resolve_client_egress_mode(Some("unknown"), true), "cloud_llm");
        assert_eq!(resolve_client_egress_mode(Some("strictly_local"), false), "cloud_llm");
        assert_eq!(resolve_client_egress_mode(Some("strictly_local"), true), "strictly_local");
        assert_eq!(resolve_client_egress_mode(Some(" STRICTLY_LOCAL "), true), "strictly_local");
    }

    #[test]
    fn constant_time_equality_and_namespace_bola_isolation() {
        assert!(constant_time_eq(b"abcdef012345", b"abcdef012345"));
        assert!(!constant_time_eq(b"abcdef012345", b"abcdef012346"));
        assert!(!constant_time_eq(b"short", b"longer"));

        let bound = "ws:0123456789abcdef0123456789abcdef";
        assert_eq!(resolve_authorized_namespace(bound, None).unwrap(), bound);
        assert_eq!(resolve_authorized_namespace(bound, Some("")).unwrap(), bound);
        assert_eq!(resolve_authorized_namespace(bound, Some(bound)).unwrap(), bound);
        let child = format!("{bound}::payments");
        assert_eq!(resolve_authorized_namespace(bound, Some(&child)).unwrap(), child);
        assert!(resolve_authorized_namespace(bound, Some("ws:foreign")).is_err());
        assert!(!is_namespace_within_boundary(bound, ""));
        assert!(!is_namespace_within_boundary(bound, &format!("{bound}extra")));
        assert!(is_namespace_within_boundary(bound, &child));

        assert_eq!(
            normalize_constitution_project_namespace("cortex-core").as_deref(),
            Some("proj:cortex-core")
        );
        assert_eq!(
            normalize_constitution_project_namespace("proj:cortex-core").as_deref(),
            Some("proj:cortex-core")
        );
        assert!(normalize_constitution_project_namespace("ws:eb3055bb30940f67").is_none());
        assert!(normalize_constitution_project_namespace("WS:eb3055bb30940f67").is_none());
        assert!(normalize_constitution_project_namespace("proj:ws:evil").is_none());
        assert!(normalize_constitution_project_namespace("proj:a::b").is_none());
    }

    #[test]
    fn resolve_logical_workspace_namespace_ignores_unsigned_constitution_project_id() {
        let dir = std::env::temp_dir().join(format!("cx-ipc-ns16-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let git_cortex = dir.join(".git").join("cortex");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&git_cortex).unwrap();
        fs::create_dir_all(dir.join("_genesis")).unwrap();
        fs::write(
            dir.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nproject_id: \"ws:eb3055bb30940f67d0847c408c7dd1e0\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n",
        )
        .unwrap();
        let token_path = git_cortex.join("ws_cap.token");
        let expected = workspace_namespace_from_token_path(&token_path).unwrap();
        let resolved = resolve_logical_workspace_namespace(&dir, &token_path).unwrap();
        assert_eq!(resolved, expected);
        assert_ne!(resolved, "ws:eb3055bb30940f67d0847c408c7dd1e0");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_ws_cap_token_rejects_invalid_utf8_safely() {
        let dir = std::env::temp_dir().join(format!("cx-ipc-utf8-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();

        let token_path = dir.join("ws_cap.token");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&token_path)
                .unwrap();
            let mut invalid_bytes = vec![0xFFu8, 0xFE, 0xFD, 0x80];
            invalid_bytes.extend_from_slice(&[b'a'; 64]);
            f.write_all(&invalid_bytes).unwrap();
        }
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_ws_cap_token_file(&token_path).expect_err("must reject invalid UTF-8");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h7_strict_loopback_url_and_0600_local_endpoint_config_verification() {
        assert!(is_strict_loopback_http_url("http://127.0.0.1:11434"));
        assert!(is_strict_loopback_http_url("http://localhost:8080/v1"));
        assert!(is_strict_loopback_http_url("https://[::1]:8443/api"));
        assert!(!is_strict_loopback_http_url("https://api.openai.com/v1"));
        assert!(!is_strict_loopback_http_url("http://127.0.0.1@evil.com/v1"));
        assert!(!is_strict_loopback_http_url("ftp://127.0.0.1:21"));
        assert!(!is_strict_loopback_http_url("http://127.0.0.1:0"));

        let dir = std::env::temp_dir().join(format!("cx-ipc-h7-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();

        let cfg = dir.join("local_endpoint.json");
        fs::write(&cfg, r#"{"verified":true,"endpoint":"http://127.0.0.1:11434"}"#).unwrap();
        // World/group-readable `0644` must fail closed!
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!verify_local_endpoint_from_config_file(&cfg));

        // Strict `0600` with verified loopback succeeds!
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_local_endpoint_from_config_file(&cfg));

        // Non-loopback URL even with `0600` + `verified: true` MUST fail closed!
        fs::write(&cfg, r#"{"verified":true,"endpoint":"https://api.anthropic.com"}"#).unwrap();
        assert!(!verify_local_endpoint_from_config_file(&cfg));

        // `verified: false` fails closed!
        fs::write(&cfg, r#"{"verified":false,"endpoint":"http://127.0.0.1:11434"}"#).unwrap();
        assert!(!verify_local_endpoint_from_config_file(&cfg));

        // Symlink to valid `0600` config fails closed (`O_NOFOLLOW`)!
        fs::write(&cfg, r#"{"verified":true,"endpoint":"http://127.0.0.1:11434"}"#).unwrap();
        let sym = dir.join("sym_endpoint.json");
        std::os::unix::fs::symlink(&cfg, &sym).unwrap();
        assert!(!verify_local_endpoint_from_config_file(&sym));

        // `H7`: Group/world-writable parent directory (`0777`) MUST fail closed!
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            !verify_local_endpoint_from_config_file(&cfg),
            "H7: world-writable parent dir must fail closed"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(verify_local_endpoint_from_config_file(&cfg));

        // `H7`: Symlinked ancestor directory MUST fail closed!
        let sym_parent = std::env::temp_dir().join(format!("cx-ipc-h7-symp-{}", std::process::id()));
        let _ = fs::remove_file(&sym_parent);
        std::os::unix::fs::symlink(&dir, &sym_parent).unwrap();
        assert!(
            !verify_local_endpoint_from_config_file(&sym_parent.join("local_endpoint.json")),
            "H7: symlinked parent directory must fail closed"
        );
        let _ = fs::remove_file(&sym_parent);

        // `H7`: Workspace `<common_git_dir>/cortex/local_endpoint.json` (`0700` dir, `0600` file) works cleanly.
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&ws)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        let git_cortex = ws.join(".git/cortex");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&git_cortex).unwrap();
        let ws_cfg = git_cortex.join("local_endpoint.json");
        fs::write(&ws_cfg, r#"{"verified":true,"endpoint":"http://127.0.0.1:11434"}"#).unwrap();
        fs::set_permissions(&ws_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_local_endpoint_from_config(&ws));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn binary_build_hash_uses_256kib_buffer_and_preserves_exact_blake3_digest() {
        assert_eq!(BINARY_HASH_READ_BUFFER_BYTES, 256 * 1024);
        let exe_path = std::env::current_exe().expect("resolve current_exe");
        let exe_bytes = fs::read(&exe_path).expect("read current_exe");
        let expected = blake3::hash(&exe_bytes).to_hex().to_string();
        assert_eq!(compute_binary_build_hash(), expected.as_str());
    }

    #[test]
    fn df314_44_compute_current_exe_build_hash_is_readonly_and_never_mutates_cached_hash() {
        let cached_before = compute_binary_build_hash();
        let cached_ptr_before = cached_before.as_ptr();
        let on_disk = compute_current_exe_build_hash().expect("hash current_exe on disk");
        assert_eq!(on_disk.as_str(), cached_before);

        // Verify shared `hash_file_blake3` reflects on-disk replacements cleanly without affecting
        // the immutable process-lifetime `BINARY_BUILD_HASH` `OnceLock`.
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp_bin = std::env::temp_dir().join(format!("cx-ipc-binhash-{}", &nonce[..12]));
        fs::write(&tmp_bin, b"cortex-image-v1").unwrap();
        let h1 = hash_file_blake3(&tmp_bin).expect("hash v1");
        fs::write(&tmp_bin, b"cortex-image-v2-rebuilt").unwrap();
        let h2 = hash_file_blake3(&tmp_bin).expect("hash v2");
        let _ = fs::remove_file(&tmp_bin);

        assert_ne!(h1, h2);
        let cached_after = compute_binary_build_hash();
        assert_eq!(cached_after, cached_before);
        assert_eq!(cached_after.as_ptr(), cached_ptr_before);
    }
}
