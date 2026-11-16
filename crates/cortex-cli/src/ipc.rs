//! Hardened `0600` UDS socket activation (`launchd` `Sockets`, `systemd --user` `LISTEN_FDS`,
//! and direct `0600` bind), kernel peer UID verification (`LOCAL_PEERCRED` / `SO_PEERCRED`),
//! `HELLO` JSON handshake framing, and client RPC transport (§5.2 & §5.3, `AC-01.4`).
//!
//! Client connection attempts NEVER remove or modify socket files on `ECONNREFUSED` or any
//! other transport error, eliminating socket replacement TOCTOU races.

use crate::runtime_init::active_quant_profile_id;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};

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
            if let Ok(exe_path) = std::env::current_exe() {
                if let Ok(mut file) = File::open(&exe_path) {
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
            }
            hasher.update(PROTOCOL_VERSION.as_bytes());
            hasher.update(active_quant_profile_id().as_bytes());
            hasher.finalize().to_hex().to_string()
        })
        .as_str()
}

/// Fail-closed `egress_mode` selector (§5.3 & §5.4).
/// Returns `"strictly_local"` ONLY when `env_val` equals `"strictly_local"` (case-insensitive)
/// AND `local_endpoint_verified == true`; defaults to `"cloud_llm"` in all other cases.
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
    if let Some(p) = std::env::var_os("CORTEX_SOCKET_PATH") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME") {
        if !ch.is_empty() {
            return PathBuf::from(ch).join("run").join("daemon.sock");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".cortex")
                .join("run")
                .join("daemon.sock");
        }
    }
    PathBuf::from("/tmp/cortex-daemon.sock")
}

/// Derive a deterministic workspace namespace from `<common_git_dir>/cortex/ws_cap.token`
/// so a repository root, its subdirectories, and its linked `git worktree`s share memory
/// seamlessly while remaining isolated from foreign repositories.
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

/// Enforce IPC-level BOLA isolation on requested namespaces:
/// `None` or `""` resolves to `bound_namespace`; explicit `ns` must equal `bound_namespace`
/// or be a hierarchical child `<bound_namespace>::<sub>`.
pub fn resolve_authorized_namespace(
    bound_namespace: &str,
    requested: Option<&str>,
) -> Result<String, &'static str> {
    match requested.map(str::trim) {
        None | Some("") => Ok(bound_namespace.to_string()),
        Some(ns) if ns == bound_namespace => Ok(ns.to_string()),
        Some(ns) => {
            let prefix = format!("{bound_namespace}::");
            if ns.starts_with(&prefix) && ns.len() > prefix.len() {
                Ok(ns.to_string())
            } else {
                Err("requested namespace is outside authenticated workspace boundary")
            }
        }
    }
}

/// Verify kernel peer UID on a raw UDS socket descriptor (`LOCAL_PEERCRED` on macOS,
/// `SO_PEERCRED` on Linux) and ensure it matches `geteuid()`.
pub fn verify_peer_uid_raw_fd(fd: RawFd) -> io::Result<u32> {
    let expected_uid = current_euid();

    #[cfg(target_os = "macos")]
    let peer_uid = {
        // Darwin `<sys/un.h>`: `SOL_LOCAL == 0`, `LOCAL_PEERCRED` populates `libc::xucred`.
        const SOL_LOCAL_LEVEL: libc::c_int = 0;
        let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL_LEVEL,
                libc::LOCAL_PEERCRED,
                (&mut cred as *mut libc::xucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        cred.cr_uid
    };

    #[cfg(target_os = "linux")]
    let peer_uid = {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        cred.uid
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let peer_uid = {
        let _ = fd;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credential verification unsupported on this OS",
        ));
    };

    if peer_uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("UDS peer UID {peer_uid} does not match daemon EUID {expected_uid}"),
        ));
    }
    Ok(peer_uid)
}

/// Verify peer UID on a `tokio::net::UnixStream` via both Tokio `peer_cred()` and raw `getsockopt`.
pub fn verify_stream_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let expected_uid = current_euid();
    let tokio_cred = stream.peer_cred()?;
    if tokio_cred.uid() != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "UDS peer_cred UID {} does not match EUID {}",
                tokio_cred.uid(),
                expected_uid
            ),
        ));
    }
    verify_peer_uid_raw_fd(stream.as_raw_fd())
}

/// Adopt an already-bound listening Unix domain socket FD (passed via `systemd` `LISTEN_FDS`
/// or `launchd` `launch_activate_socket`), validating `S_IFSOCK`, setting `FD_CLOEXEC` and
/// `O_NONBLOCK`, and wrapping it in `tokio::net::UnixListener`.
pub fn adopt_inherited_unix_socket_fd(raw_fd: RawFd) -> io::Result<UnixListener> {
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative socket file descriptor",
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(raw_fd, &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inherited file descriptor is not a Unix socket (S_IFSOCK check failed)",
        ));
    }

    let fd_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: Caller hands ownership of a validated listening socket FD to `UnixListener`.
    let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(raw_fd) };
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

/// Check `LISTEN_FDS` and `LISTEN_PID` for Linux `systemd --user` `.socket` activation (`FD 3`).
pub fn try_activate_systemd_listen_fds() -> io::Result<Option<UnixListener>> {
    let Ok(fds_raw) = std::env::var("LISTEN_FDS") else {
        return Ok(None);
    };
    let count: usize = fds_raw.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid LISTEN_FDS integer value",
        )
    })?;
    if count == 0 {
        return Ok(None);
    }
    if let Ok(pid_raw) = std::env::var("LISTEN_PID") {
        let trimmed = pid_raw.trim();
        if !trimmed.is_empty() {
            let target_pid: u32 = trimmed.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid LISTEN_PID value")
            })?;
            if target_pid != std::process::id() {
                return Ok(None);
            }
        }
    }
    adopt_inherited_unix_socket_fd(SD_LISTEN_FDS_START).map(Some)
}

/// Send `READY=1\n` to `NOTIFY_SOCKET` when `--systemd-notify` is active.
pub fn notify_systemd_ready() -> io::Result<bool> {
    let Some(raw_sock) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    let path_str = raw_sock.to_string_lossy();
    if path_str.is_empty() {
        return Ok(false);
    }
    if path_str.starts_with('@') {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "abstract NOTIFY_SOCKET is disabled; use filesystem socket path",
        ));
    }
    let sock = UnixDatagram::unbound()?;
    sock.send_to(b"READY=1\n", Path::new(path_str.as_ref()))?;
    Ok(true)
}

/// Activate a named socket from macOS `launchd` (`Sockets` dictionary in `com.cortex.serve.plist`).
#[cfg(target_os = "macos")]
pub fn activate_launchd_listener(socket_name: &str) -> io::Result<UnixListener> {
    use std::ffi::CString;

    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut libc::size_t,
        ) -> libc::c_int;
    }

    let cname = CString::new(socket_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL byte in launchd socket name",
        )
    })?;
    let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: libc::size_t = 0;
    let rc = unsafe { launch_activate_socket(cname.as_ptr(), &mut fds_ptr, &mut cnt) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if fds_ptr.is_null() || cnt == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "launch_activate_socket returned 0 descriptors",
        ));
    }
    let fds = unsafe { std::slice::from_raw_parts(fds_ptr, cnt) };
    let primary_fd = fds[0];
    for &extra_fd in &fds[1..] {
        unsafe {
            libc::close(extra_fd);
        }
    }
    unsafe {
        libc::free(fds_ptr.cast::<libc::c_void>());
    }
    adopt_inherited_unix_socket_fd(primary_fd)
}

#[cfg(not(target_os = "macos"))]
pub fn activate_launchd_listener(_socket_name: &str) -> io::Result<UnixListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "launchd socket activation is only supported on macOS",
    ))
}

/// Bind a new `0600` Unix domain socket inside a `0700` parent directory owned by `geteuid()`.
/// Refuses to overwrite existing paths or symlinks.
pub fn bind_unix_socket_0600(socket_path: &Path) -> io::Result<UnixListener> {
    let euid = current_euid();
    let parent = socket_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDS socket path must have a parent directory",
        )
    })?;

    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDS parent directory must be a real directory (not a symlink)",
            ));
        }
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDS parent directory UID mismatch",
            ));
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    if fs::symlink_metadata(socket_path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "UDS socket path already exists (refusing removal): {}",
                socket_path.display()
            ),
        ));
    }

    let std_listener = std::os::unix::net::UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;

    let sock_meta = fs::symlink_metadata(socket_path)?;
    if sock_meta.file_type().is_symlink() || sock_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bound UDS socket failed ownership/symlink verification",
        ));
    }
    if (sock_meta.mode() & 0o777) != 0o600 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "bound UDS socket permissions {:o} != 0600",
                sock_meta.mode() & 0o777
            ),
        ));
    }

    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloFrame {
    pub version: String,
    pub build_hash: String,
    pub schema_version: String,
    pub model_id: String,
    pub canonical_workspace_root: String,
    pub ws_cap_token: String,
    #[serde(default)]
    pub egress_mode: Option<String>,
    #[serde(default)]
    pub origin_trace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloAck {
    pub ok: bool,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallContextRequest {
    pub query: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_token_budget")]
    pub token_budget: usize,
}

const fn default_token_budget() -> usize {
    2048
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallContextResponse {
    pub xml_context: String,
    pub nonce: String,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub matched_nodes: usize,
    pub revoked_count: usize,
    pub code_symbols_count: usize,
    pub total_latency_us: u64,
    pub code_db_latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatusResponse {
    pub version: String,
    pub build_version: String,
    pub git_sha: String,
    pub protocol_version: String,
    pub schema_version: String,
    pub model_id: String,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub uptime_secs: u64,
    pub active_nodes: usize,
}

fn default_one_way_door() -> String {
    "one_way_door".to_string()
}

fn default_two_way_door() -> String {
    "two_way_door".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteelmanRequest {
    pub decision_summary: String,
    #[serde(default = "default_one_way_door")]
    pub reversibility: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteelmanResponse {
    pub counter_thesis: String,
    pub blind_spots: Vec<String>,
    pub guardian_domains: Vec<String>,
    pub relevant_axioms: Vec<String>,
    pub prior_failures: Vec<String>,
    pub reversibility: String,
    pub requires_checklist_coverage: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachRuleRequest {
    pub title: String,
    pub body: String,
    #[serde(default = "default_two_way_door")]
    pub reversibility: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachRuleResponse {
    pub staged_uid: String,
    pub mutation_id: String,
    pub epistemic_status: String,
    pub sensitivity: String,
    pub requested_action: String,
    #[serde(default)]
    pub draft_rule_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocraticRequest {
    pub concept: String,
    #[serde(default)]
    pub scip_symbol_opt: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocraticResponse {
    pub concept: String,
    pub target_growth_domain: String,
    pub bridge_mastery_domains: Vec<String>,
    pub guiding_questions: Vec<String>,
    pub code_anchors: Vec<String>,
    pub synthesis_prompt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptRequest {
    pub conversation_id: String,
    pub transcript_path: String,
    pub delta_text: String,
    pub new_byte_offset: u64,
    pub content_prefix_blake3: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptResponse {
    pub accepted_count: usize,
    pub dropped_count: usize,
    pub watermarked_offset: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScipRequest {
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub ci_ephemeral: bool,
    /// Optional workspace-relative SCIP artifact path (`.scip` binary or `.json` fixture)
    /// validated via `validate_scip_relative_path` inside `canonical_workspace_root`.
    #[serde(default)]
    pub scip_relative_path: Option<String>,
    /// Optional custom indexer command executed strictly inside the server-pinned OS sandbox
    /// (rejected with `PERMISSION_DENIED` when `HELLO.origin_trace_id` is non-null).
    #[serde(default)]
    pub custom_cmd: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScipResponse {
    pub status: String,
    pub exit_code: u8,
    pub deduplicated_singleflight: bool,
    pub debounced_cached: bool,
    pub ingested_symbols: usize,
    pub ingested_relations: usize,
    pub evicted_cache_entries: usize,
    pub cache_bytes_after: u64,
    pub node_options: String,
    pub worktree_dir: String,
    pub target_dir: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum IpcRequest {
    Hello(HelloFrame),
    RecallContext(RecallContextRequest),
    SteelmanChallenge(SteelmanRequest),
    TeachRule(TeachRuleRequest),
    SocraticExplain(SocraticRequest),
    IngestTranscript(IngestTranscriptRequest),
    RunScip(RunScipRequest),
    Status,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Hello(HelloAck),
    RecallContext(RecallContextResponse),
    SteelmanChallenge(SteelmanResponse),
    TeachRule(TeachRuleResponse),
    SocraticExplain(SocraticResponse),
    IngestTranscript(IngestTranscriptResponse),
    RunScip(RunScipResponse),
    Status(DaemonStatusResponse),
    ShuttingDown,
    Error { code: String, message: String },
}

/// Non-blocking newline-delimited JSON framing over `tokio::net::UnixStream`
/// with strict `MAX_IPC_FRAME_BYTES` cap.
pub struct FramedUdsConn {
    stream: UnixStream,
    read_buf: Vec<u8>,
}

impl FramedUdsConn {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            read_buf: Vec::with_capacity(4096),
        }
    }

    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    pub async fn recv_frame<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        loop {
            if let Some(newline_idx) = self.read_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.read_buf.drain(..=newline_idx).collect();
                let trimmed = line_bytes
                    .strip_suffix(b"\n")
                    .unwrap_or(&line_bytes)
                    .strip_suffix(b"\r")
                    .unwrap_or(&line_bytes);
                if trimmed.is_empty() {
                    continue;
                }
                let decoded = serde_json::from_slice::<T>(trimmed).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid IPC JSON frame: {e}"),
                    )
                })?;
                return Ok(Some(decoded));
            }

            if self.read_buf.len() >= MAX_IPC_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC frame exceeded 1 MiB maximum length",
                ));
            }

            self.stream.readable().await?;
            let mut chunk = [0u8; 8192];
            match self.stream.try_read(&mut chunk) {
                Ok(0) => {
                    if self.read_buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before newline in IPC frame",
                    ));
                }
                Ok(n) => {
                    if self.read_buf.len() + n > MAX_IPC_FRAME_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "IPC frame exceeded 1 MiB maximum length",
                        ));
                    }
                    self.read_buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub async fn send_frame<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        let mut encoded = serde_json::to_vec(msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_IPC_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "outgoing IPC frame exceeds 1 MiB limit",
            ));
        }
        let mut written = 0usize;
        while written < encoded.len() {
            self.stream.writable().await?;
            match self.stream.try_write(&encoded[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "wrote 0 bytes to UDS stream",
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Read an existing `0600` `ws_cap.token` (`O_NOFOLLOW | O_NONBLOCK`, regular file, UID match).
pub fn read_ws_cap_token_file(token_path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(token_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token is not a regular file",
        ));
    }
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ws_cap.token UID mismatch",
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ws_cap.token permissions must not grant group/other access (expected 0600)",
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

/// Provision `<common_git_dir>/cortex/ws_cap.token` (`0600`) with 32 CSPRNG bytes (`64` hex chars)
/// if not yet present, or return the existing verified token.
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

    let hi = crate::xml_envelope::generate_csprng_nonce_128()?;
    let lo = crate::xml_envelope::generate_csprng_nonce_128()?;
    let token_hex = format!("{hi}{lo}");

    let tmp_path = cortex_dir.join(format!("ws_cap.token.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(token_hex.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, token_path)?;
    read_ws_cap_token_file(token_path)
}

#[derive(Debug, Clone)]
pub struct ClientConnectOptions {
    pub socket_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub requested_egress_mode: Option<String>,
    pub local_endpoint_verified: bool,
    pub origin_trace_id: Option<String>,
    pub timeout: Duration,
}

/// Authenticated UDS IPC client.
/// Never deletes or alters `socket_path` on `ECONNREFUSED` or any failure.
pub struct IpcClient {
    conn: FramedUdsConn,
    ack: HelloAck,
    timeout: Duration,
}

impl IpcClient {
    /// Connect to `cortex serve` over `0600` UDS and authenticate using
    /// `cortex_core::ipc_auth::resolve_cortex_git_token_path`.
    pub async fn connect(opts: &ClientConnectOptions) -> io::Result<Self> {
        Self::connect_and_handshake(
            opts,
            cortex_core::ipc_auth::resolve_cortex_git_token_path,
        )
        .await
    }

    pub async fn connect_and_handshake<F>(
        opts: &ClientConnectOptions,
        resolve_git_token: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(&Path) -> io::Result<(PathBuf, PathBuf)>,
    {
        let (canon_repo_root, token_path) = resolve_git_token(&opts.workspace_dir)?;
        let ws_cap_token = read_ws_cap_token_file(&token_path)?;
        let effective_egress = resolve_client_egress_mode(
            opts.requested_egress_mode.as_deref(),
            opts.local_endpoint_verified,
        );

        let hello = HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: compute_binary_build_hash().to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: active_quant_profile_id().to_string(),
            canonical_workspace_root: canon_repo_root.to_string_lossy().into_owned(),
            ws_cap_token,
            egress_mode: Some(effective_egress.to_string()),
            origin_trace_id: opts.origin_trace_id.clone(),
        };

        Self::connect_with_custom_hello(&opts.socket_path, hello, opts.timeout).await
    }

    pub async fn connect_with_custom_hello(
        socket_path: &Path,
        hello: HelloFrame,
        timeout: Duration,
    ) -> io::Result<Self> {
        // Strictly connect-only: on ECONNREFUSED or ENOENT, propagate error immediately
        // without touching `socket_path`.
        let stream = tokio::time::timeout(timeout, UnixStream::connect(socket_path))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDS connect timed out"))??;

        verify_stream_peer_uid(&stream)?;

        let mut conn = FramedUdsConn::new(stream);
        tokio::time::timeout(timeout, conn.send_frame(&IpcRequest::Hello(hello)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HELLO write timed out"))??;

        let resp = tokio::time::timeout(timeout, conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HELLO ack timed out"))??
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed stream on HELLO")
            })?;

        match resp {
            IpcResponse::Hello(ack) if ack.ok => Ok(Self { conn, ack, timeout }),
            IpcResponse::Hello(ack) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "HELLO rejected ({}): {}",
                    ack.error_code.as_deref().unwrap_or("AUTH_FAILED"),
                    ack.message.as_deref().unwrap_or("handshake failed")
                ),
            )),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("HELLO error ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected response to HELLO: {other:?}"),
            )),
        }
    }

    #[inline]
    pub fn hello_ack(&self) -> &HelloAck {
        &self.ack
    }

    pub async fn recall_context(
        &mut self,
        query: impl Into<String>,
        namespace: Option<String>,
        token_budget: usize,
    ) -> io::Result<RecallContextResponse> {
        let req = IpcRequest::RecallContext(RecallContextRequest {
            query: query.into(),
            namespace,
            token_budget,
        });
        tokio::time::timeout(self.timeout, self.conn.send_frame(&req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "recall_context send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "recall_context recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during recall_context",
                )
            })?;

        match resp {
            IpcResponse::RecallContext(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("recall_context failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected recall_context response: {other:?}"),
            )),
        }
    }

    pub async fn status(&mut self) -> io::Result<DaemonStatusResponse> {
        tokio::time::timeout(self.timeout, self.conn.send_frame(&IpcRequest::Status))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "status send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "status recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during status",
                )
            })?;

        match resp {
            IpcResponse::Status(st) => Ok(st),
            IpcResponse::Error { code, message } => {
                Err(io::Error::other(format!("status failed ({code}): {message}")))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected status response: {other:?}"),
            )),
        }
    }

    pub async fn steelman_challenge(
        &mut self,
        req: SteelmanRequest,
    ) -> io::Result<SteelmanResponse> {
        tokio::time::timeout(
            self.timeout,
            self.conn.send_frame(&IpcRequest::SteelmanChallenge(req)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "steelman send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "steelman recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during steelman_challenge",
                )
            })?;

        match resp {
            IpcResponse::SteelmanChallenge(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("steelman_challenge failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected steelman_challenge response: {other:?}"),
            )),
        }
    }

    pub async fn teach_rule(&mut self, req: TeachRuleRequest) -> io::Result<TeachRuleResponse> {
        tokio::time::timeout(
            self.timeout,
            self.conn.send_frame(&IpcRequest::TeachRule(req)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "teach_rule send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "teach_rule recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during teach_rule",
                )
            })?;

        match resp {
            IpcResponse::TeachRule(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED") || code.contains("BOLA") {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::InvalidInput
                };
                Err(io::Error::new(
                    kind,
                    format!("PermissionDenied ({code}): {message}"),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected teach_rule response: {other:?}"),
            )),
        }
    }

    pub async fn socratic_explain(&mut self, req: SocraticRequest) -> io::Result<SocraticResponse> {
        tokio::time::timeout(
            self.timeout,
            self.conn.send_frame(&IpcRequest::SocraticExplain(req)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socratic send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socratic recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during socratic_explain",
                )
            })?;

        match resp {
            IpcResponse::SocraticExplain(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socratic_explain failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected socratic_explain response: {other:?}"),
            )),
        }
    }

    pub async fn ingest_transcript(
        &mut self,
        req: IngestTranscriptRequest,
    ) -> io::Result<IngestTranscriptResponse> {
        tokio::time::timeout(
            self.timeout,
            self.conn.send_frame(&IpcRequest::IngestTranscript(req)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ingest_transcript send timed out"))??;

        let resp = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ingest_transcript recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during ingest_transcript",
                )
            })?;

        match resp {
            IpcResponse::IngestTranscript(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::other(format!(
                "ingest_transcript failed ({code}): {message}"
            ))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected ingest_transcript response: {other:?}"),
            )),
        }
    }

    pub async fn run_scip(&mut self, req: RunScipRequest) -> io::Result<RunScipResponse> {
        let scip_rpc_timeout = self.timeout.max(Duration::from_secs(185));
        tokio::time::timeout(
            self.timeout,
            self.conn.send_frame(&IpcRequest::RunScip(req)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "run_scip send timed out"))??;

        let resp = tokio::time::timeout(scip_rpc_timeout, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "run_scip recv timed out"))??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "daemon closed stream during run_scip",
                )
            })?;

        match resp {
            IpcResponse::RunScip(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED")
                    || code.contains("BOLA")
                    || code.contains("TAMPER")
                {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::Other
                };
                Err(io::Error::new(
                    kind,
                    format!("run_scip failed ({code}): {message}"),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected run_scip response: {other:?}"),
            )),
        }
    }

    pub async fn request_shutdown(&mut self) -> io::Result<()> {
        tokio::time::timeout(self.timeout, self.conn.send_frame(&IpcRequest::Shutdown))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shutdown send timed out"))??;
        let _ = tokio::time::timeout(self.timeout, self.conn.recv_frame::<IpcResponse>()).await;
        Ok(())
    }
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
        assert_eq!(
            resolve_client_egress_mode(Some("strictly_local"), false),
            "cloud_llm"
        );
        assert_eq!(
            resolve_client_egress_mode(Some("strictly_local"), true),
            "strictly_local"
        );
        assert_eq!(
            resolve_client_egress_mode(Some(" STRICTLY_LOCAL "), true),
            "strictly_local"
        );
    }

    #[test]
    fn constant_time_equality_behaves_deterministically() {
        assert!(constant_time_eq(b"abcdef012345", b"abcdef012345"));
        assert!(!constant_time_eq(b"abcdef012345", b"abcdef012346"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn namespace_authorization_enforces_workspace_boundary() {
        let bound = "ws:0123456789abcdef0123456789abcdef";
        assert_eq!(resolve_authorized_namespace(bound, None).unwrap(), bound);
        assert_eq!(resolve_authorized_namespace(bound, Some("")).unwrap(), bound);
        assert_eq!(
            resolve_authorized_namespace(bound, Some(bound)).unwrap(),
            bound
        );
        let child = format!("{bound}::payments");
        assert_eq!(
            resolve_authorized_namespace(bound, Some(&child)).unwrap(),
            child
        );
        assert!(resolve_authorized_namespace(bound, Some("ws:foreign")).is_err());
        assert!(resolve_authorized_namespace(bound, Some("stripe")).is_err());
    }

    #[test]
    fn read_ws_cap_token_rejects_invalid_utf8_safely() {
        let dir = std::env::temp_dir().join(format!("cx-ipc-utf8-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create temp dir");

        let token_path = dir.join("ws_cap.token");
        {
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW);
            let mut f = opts.open(&token_path).expect("create 0600 token file");
            let mut invalid_bytes = vec![0xFFu8, 0xFE, 0xFD, 0x80];
            invalid_bytes.extend_from_slice(&[b'a'; 64]);
            f.write_all(&invalid_bytes).expect("write non-utf8 bytes");
        }
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600))
            .expect("enforce 0600 mode");

        let err = read_ws_cap_token_file(&token_path)
            .expect_err("non-UTF-8 ws_cap.token bytes must return InvalidData");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&dir);
    }
}
