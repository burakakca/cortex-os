//! Hardened `0600` UDS socket activation, kernel peer UID verification, `HELLO` JSON handshake
//! framing, cryptographic workspace namespace derivation, and client RPC transport (§5.2 & §5.3, `AC-01.4`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod client;
pub mod peer_process;
pub mod protocol;
pub mod transport;

pub use client::*;
pub use peer_process::*;
pub use protocol::*;
pub use transport::*;

use crate::runtime_init::active_quant_profile_id;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const PROTOCOL_VERSION: &str = "3.3.0-FINAL";
pub const SCHEMA_VERSION: &str = "3.3.0-FINAL";
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;
pub const SD_LISTEN_FDS_START: RawFd = 3;

static BINARY_BUILD_HASH: OnceLock<String> = OnceLock::new();

#[inline]
pub fn current_euid() -> u32 {
    // SAFETY: POSIX `geteuid(2)` takes no arguments, is thread-safe, and never fails.
    unsafe { libc::geteuid() }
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

/// Compute and cache the `blake3` hex digest of the running binary (`HELLO.build_hash`).
pub fn compute_binary_build_hash() -> &'static str {
    BINARY_BUILD_HASH
        .get_or_init(|| {
            let mut hasher = blake3::Hasher::new();
            if let Ok(exe_path) = std::env::current_exe()
                && let Ok(mut file) = File::open(&exe_path)
            {
                let mut buf = [0u8; 65536];
                loop {
                    match file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                        }
                        Err(_) => break,
                    }
                }
                return hasher.finalize().to_hex().to_string();
            }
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
}
