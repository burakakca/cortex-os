//! Hardened `0600` UDS socket activation (`launchd` `Sockets`, `systemd --user` `LISTEN_FDS`,
//! direct `0600` bind), kernel peer UID verification (`LOCAL_PEERCRED` / `SO_PEERCRED`),
//! `ws_cap.token` `O_NOFOLLOW` I/O, and framed newline-delimited JSON transport.

#![forbid(unsafe_code)]

use super::{current_euid, MAX_IPC_FRAME_BYTES};
use serde::{de::DeserializeOwned, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};

/// Verify kernel peer UID on a raw UDS socket descriptor (`LOCAL_PEERCRED` on macOS,
/// `SO_PEERCRED` on Linux) and ensure it matches `geteuid()`.
pub fn verify_peer_uid_raw_fd(fd: RawFd) -> io::Result<u32> {
    let expected_uid = current_euid();
    let peer_uid = cortex_sys::uds::peer_uid(fd)?;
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

/// Safely adopt an [`OwnedFd`] bound listening Unix domain socket, validating `S_IFSOCK`,
/// setting `FD_CLOEXEC` + `O_NONBLOCK`, and wrapping it in `tokio::net::UnixListener`.
pub fn adopt_owned_unix_socket_fd(fd: OwnedFd) -> io::Result<UnixListener> {
    let std_listener = cortex_sys::uds::adopt_owned_unix_listener(fd)?;
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

/// Return `true` iff `FD_CLOEXEC` is set on `listener`'s underlying file descriptor.
pub fn listener_has_cloexec(listener: &UnixListener) -> io::Result<bool> {
    cortex_sys::uds::fd_has_cloexec(listener.as_raw_fd())
}

/// Check `LISTEN_FDS` and `LISTEN_PID` for Linux `systemd --user` `.socket` activation (`FD 3`).
pub fn try_activate_systemd_listen_fds() -> io::Result<Option<UnixListener>> {
    let Some(std_listener) = cortex_sys::uds::activate_systemd_socket()? else {
        return Ok(None);
    };
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener).map(Some)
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
pub fn activate_launchd_listener(socket_name: &str) -> io::Result<UnixListener> {
    let std_listener = cortex_sys::uds::activate_launchd_socket(socket_name)?;
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

/// RAII wrapper around an exclusively `flock`-locked file descriptor that calls `File::unlock()`
/// (`flock(LOCK_UN)`) explicitly on drop before closing the descriptor.
///
/// Explicit `LOCK_UN` releases the advisory lock from the kernel open file description
/// immediately, even if a concurrently spawned child process temporarily holds an inherited
/// `O_CLOEXEC` duplicate descriptor prior to `execve`/`posix_spawn` descriptor teardown.
struct SocketLockFile(File);

impl Drop for SocketLockFile {
    fn drop(&mut self) {
        while matches!(
            self.0.unlock(),
            Err(err) if err.kind() == io::ErrorKind::Interrupted
        ) {}
    }
}

/// RAII ownership guard for a self-bound `0600` Unix domain socket.
///
/// Holds an exclusive OS advisory lock (`flock`) on `<socket_path>.lock` for the daemon's
/// lifetime so concurrent `cortex serve` launches fail closed immediately without touching the
/// live socket, and unlinks the exact `(dev, ino)` socket inode on graceful shutdown while the
/// lock is still held.
pub struct BoundSocketGuard {
    socket_path: PathBuf,
    dev: u64,
    ino: u64,
    euid: u32,
    unlink_on_drop: bool,
    _lock_file: SocketLockFile,
}

impl BoundSocketGuard {
    /// Disable socket-path unlinking when this guard drops (used by standalone callers that manage
    /// socket cleanup externally).
    pub fn disarm(mut self) {
        self.unlink_on_drop = false;
    }
}

impl Drop for BoundSocketGuard {
    fn drop(&mut self) {
        if !self.unlink_on_drop {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
            && meta.uid() == self.euid
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

fn socket_lock_path(socket_path: &Path) -> io::Result<PathBuf> {
    if socket_path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDS socket path must have a file name",
        ));
    }
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    Ok(PathBuf::from(os))
}

/// Ensure `parent` exists as a non-symlink `euid`-owned `0700` directory via `O_DIRECTORY |
/// O_NOFOLLOW` + `fstat` + `fchmod`, returning its canonical path.
fn ensure_private_socket_parent(parent: &Path, euid: u32) -> io::Result<PathBuf> {
    if parent.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDS socket path must have a non-empty parent directory",
        ));
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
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
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(e) => return Err(e),
    }

    // Open `parent` directly with `O_DIRECTORY | O_NOFOLLOW` so `fstat` and `fchmod` operate on
    // the exact directory descriptor with zero path-swap TOCTOU.
    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let dir_meta = dir_fd.metadata()?;
    if !dir_meta.is_dir() || dir_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDS parent directory failed ownership/type verification",
        ));
    }
    if (dir_meta.mode() & 0o777) != 0o700 {
        dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
        let verified = dir_fd.metadata()?;
        if !verified.is_dir() || verified.uid() != euid || (verified.mode() & 0o777) != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "UDS parent directory permissions {:o} != 0700",
                    verified.mode() & 0o777
                ),
            ));
        }
    }
    fs::canonicalize(parent)
}

/// Acquire an exclusive `flock` on `<socket_path>.lock` (`O_NOFOLLOW | O_NONBLOCK`, regular file,
/// `nlink == 1`, `uid == euid`, non-world-writable, verified `0600` + post-lock inode identity).
fn acquire_socket_lock_file(lock_path: &Path, euid: u32) -> io::Result<SocketLockFile> {
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;
    let lock_meta = lock_file.metadata()?;
    if !lock_meta.is_file() || lock_meta.uid() != euid || lock_meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDS lockfile failed regular-file/hardlink/ownership verification",
        ));
    }
    if (lock_meta.mode() & 0o002) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDS lockfile is world-writable (refusing lock)",
        ));
    }
    if (lock_meta.mode() & 0o777) != 0o600 {
        lock_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let verified = lock_file.metadata()?;
        if !verified.is_file()
            || verified.uid() != euid
            || verified.nlink() != 1
            || (verified.mode() & 0o777) != 0o600
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "UDS lockfile permissions {:o} != 0600",
                    verified.mode() & 0o777
                ),
            ));
        }
    }
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "UDS socket lock is already held by a live daemon: {}",
                    lock_path.display()
                ),
            ));
        }
        Err(fs::TryLockError::Error(e)) => return Err(e),
    }
    let lock_guard = SocketLockFile(lock_file);
    // Verify the locked FD still matches the live directory entry at `lock_path` (not an unlinked
    // orphan inode) before acting on `socket_path`.
    let path_meta = fs::symlink_metadata(lock_path)?;
    if path_meta.file_type().is_symlink()
        || !path_meta.is_file()
        || path_meta.uid() != euid
        || path_meta.dev() != lock_meta.dev()
        || path_meta.ino() != lock_meta.ino()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDS lockfile inode changed during lock acquisition",
        ));
    }
    Ok(lock_guard)
}

/// Bounded (`200 ms`) UDS liveness check so a paused/full-backlog legacy unlocked listener on
/// Linux can never block daemon startup indefinitely.
fn check_socket_connection_refused_bounded(socket_path: &Path) -> io::Result<bool> {
    let target = socket_path.to_path_buf();
    let (tx, rx) = mpsc::sync_channel::<io::Result<()>>(1);
    let _ = std::thread::Builder::new()
        .name("uds-stale-check".to_string())
        .spawn(move || {
            let res = std::os::unix::net::UnixStream::connect(&target).map(drop);
            let _ = tx.send(res);
        })?;
    match rx.recv_timeout(Duration::from_millis(200)) {
        Ok(Ok(())) => Ok(false),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(true),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "UDS liveness check timed out",
        )),
    }
}

/// While holding the exclusive lockfile, safely unlink `socket_path` strictly when it is a
/// verified non-symlink `euid`-owned `S_IFSOCK` whose bounded connect check returns
/// `ConnectionRefused`.
fn reclaim_stale_socket_if_dead(socket_path: &Path, euid: u32) -> io::Result<()> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "UDS socket path failed symlink/ownership verification: {}",
                        socket_path.display()
                    ),
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "UDS socket path already exists and is not a Unix socket (refusing removal): {}",
                        socket_path.display()
                    ),
                ));
            }
            match check_socket_connection_refused_bounded(socket_path) {
                Ok(true) => fs::remove_file(socket_path)?,
                Ok(false) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "UDS socket already has an active listener: {}",
                            socket_path.display()
                        ),
                    ));
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "UDS socket path already exists and liveness check failed ({e}): {}",
                            socket_path.display()
                        ),
                    ));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Bind a new `0600` Unix domain socket inside a `0700` parent directory owned by `geteuid()`,
/// returning both the listener and an RAII [`BoundSocketGuard`] that holds an exclusive OS lock
/// on `<socket_path>.lock` and unlinks the bound `(dev, ino)` inode on graceful drop.
///
/// Safely reclaims a leftover dead socket (e.g. after a reboot or crash) ONLY when:
/// 1. the parent directory is verified non-symlink, `euid`-owned, and `0700` via `O_DIRECTORY | O_NOFOLLOW`;
/// 2. this process holds the exclusive `O_NOFOLLOW` `0600` advisory lock on `<socket_path>.lock`;
/// 3. `lstat(socket_path)` confirms a non-symlink `S_IFSOCK` owned by `euid`; and
/// 4. a bounded `UnixStream::connect` check returns `ConnectionRefused` (no live listener).
pub fn bind_unix_socket_0600_locked(
    socket_path: &Path,
) -> io::Result<(UnixListener, BoundSocketGuard)> {
    let euid = current_euid();
    let parent = socket_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDS socket path must have a parent directory",
        )
    })?;
    let file_name = socket_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDS socket path must have a file name",
        )
    })?;
    let canon_parent = ensure_private_socket_parent(parent, euid)?;
    let canonical_socket_path = canon_parent.join(file_name);
    let lock_path = socket_lock_path(&canonical_socket_path)?;
    let lock_file = acquire_socket_lock_file(&lock_path, euid)?;

    reclaim_stale_socket_if_dead(socket_path, euid)?;

    let std_listener = std::os::unix::net::UnixListener::bind(socket_path)?;
    let cleanup_new_socket = || {
        if let Ok(m) = fs::symlink_metadata(socket_path)
            && !m.file_type().is_symlink()
            && m.file_type().is_socket()
            && m.uid() == euid
        {
            let _ = fs::remove_file(socket_path);
        }
    };
    if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        drop(std_listener);
        cleanup_new_socket();
        return Err(e);
    }
    let sock_meta = match fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) => {
            drop(std_listener);
            cleanup_new_socket();
            return Err(e);
        }
    };
    if sock_meta.file_type().is_symlink()
        || !sock_meta.file_type().is_socket()
        || sock_meta.uid() != euid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bound UDS socket failed ownership/symlink verification",
        ));
    }
    // Construct the armed guard before mode, nonblocking, and Tokio adoption checks so any error
    // immediately unlinks our exact `(dev, ino)` inode while `_lock_file` is still held.
    let guard = BoundSocketGuard {
        socket_path: canonical_socket_path,
        dev: sock_meta.dev(),
        ino: sock_meta.ino(),
        euid,
        unlink_on_drop: true,
        _lock_file: lock_file,
    };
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
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(io::Error::other(
            "UDS listener adoption requires an active Tokio runtime",
        ));
    }
    let listener = UnixListener::from_std(std_listener)?;
    Ok((listener, guard))
}

/// Bind a new `0600` Unix domain socket inside a `0700` parent directory owned by `geteuid()`.
pub fn bind_unix_socket_0600(socket_path: &Path) -> io::Result<UnixListener> {
    let (listener, guard) = bind_unix_socket_0600_locked(socket_path)?;
    guard.disarm();
    Ok(listener)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_init::build_tokio_runtime;

    #[test]
    fn bind_unix_socket_0600_hardens_preexisting_permissive_parent_dir_l12() {
        let root = std::env::temp_dir().join(format!(
            "cx-uds-l12-{}-{}",
            std::process::id(),
            crate::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "abcd1234".to_string())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        let _ = fs::remove_dir_all(&root);
        let run_dir = root.join("run");
        fs::create_dir_all(&run_dir).expect("mkdir run_dir");
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert_eq!(fs::symlink_metadata(&run_dir).unwrap().mode() & 0o777, 0o755);

        let sock_path = run_dir.join("daemon.sock");
        let rt = build_tokio_runtime(1).expect("tokio rt");
        rt.block_on(async {
            let listener = bind_unix_socket_0600(&sock_path).expect("bind hardens parent to 0700");
            let parent_meta = fs::symlink_metadata(&run_dir).expect("parent meta");
            let sock_meta = fs::symlink_metadata(&sock_path).expect("sock meta");
            assert_eq!(parent_meta.mode() & 0o777, 0o700);
            assert_eq!(sock_meta.mode() & 0o777, 0o600);
            drop(listener);
        });

        // Pre-existing symlink parent directory MUST fail closed with PermissionDenied.
        let link_dir = root.join("run_link");
        std::os::unix::fs::symlink(&run_dir, &link_dir).expect("symlink parent");
        rt.block_on(async {
            let err = bind_unix_socket_0600(&link_dir.join("daemon2.sock"))
                .expect_err("symlink parent must be denied");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        });

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bind_unix_socket_0600_locked_reclaims_stale_socket_guards_live_and_rejects_tamper() {
        let root = std::env::temp_dir().join(format!(
            "cx-uds-stale-{}-{}",
            std::process::id(),
            crate::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "beefcafe".to_string())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        let _ = fs::remove_dir_all(&root);
        let run_dir = root.join("run");
        let sock_path = run_dir.join("daemon.sock");
        let rt = build_tokio_runtime(1).expect("tokio rt");

        rt.block_on(async {
            // 1. Live guarded daemon blocks concurrent bind via flock without disturbing socket.
            let (listener1, guard1) =
                bind_unix_socket_0600_locked(&sock_path).expect("initial locked bind");
            let err_live = bind_unix_socket_0600_locked(&sock_path)
                .err()
                .expect("second locked bind must fail while first holds flock");
            assert_eq!(err_live.kind(), io::ErrorKind::AddrInUse);
            assert!(
                std::os::unix::net::UnixStream::connect(&sock_path).is_ok(),
                "failed concurrent bind must leave live listener intact"
            );

            // 2. Disarm + drop simulates unclean reboot / SIGKILL leaving dead socket on disk.
            guard1.disarm();
            drop(listener1);
            assert!(
                fs::symlink_metadata(&sock_path)
                    .expect("stale socket left on disk")
                    .file_type()
                    .is_socket()
            );
            // Wait briefly for any concurrent parallel test subprocess `fork`/`exec` to close
            // inherited `FD_CLOEXEC` descriptors before asserting the dead socket refuses peers.
            let stale_deadline = std::time::Instant::now() + Duration::from_millis(500);
            let stale_err = loop {
                match std::os::unix::net::UnixStream::connect(&sock_path) {
                    Err(e) => break e,
                    Ok(stream) => {
                        drop(stream);
                        assert!(
                            std::time::Instant::now() < stale_deadline,
                            "dead socket must refuse connections within 500ms after listener drop"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            };
            assert_eq!(stale_err.kind(), io::ErrorKind::ConnectionRefused);

            // 3. Reboot recovery: new bind safely reclaims dead stale socket and serves live peers.
            let (listener2, guard2) =
                bind_unix_socket_0600_locked(&sock_path).expect("reclaim dead stale socket");
            assert!(
                std::os::unix::net::UnixStream::connect(&sock_path).is_ok(),
                "reclaimed socket must accept live connections"
            );

            // 4. Graceful drop removes the exact bound socket inode cleanly.
            drop(listener2);
            drop(guard2);
            assert!(
                fs::symlink_metadata(&sock_path).is_err(),
                "graceful drop of armed guard must unlink its bound socket"
            );

            // 5. Legacy unlocked live listener is still protected via bounded connect() check.
            let unlocked_listener =
                bind_unix_socket_0600(&sock_path).expect("unlocked standalone bind");
            let err_unlocked = bind_unix_socket_0600_locked(&sock_path)
                .err()
                .expect("must not unlink live unlocked listener");
            assert_eq!(err_unlocked.kind(), io::ErrorKind::AddrInUse);
            assert!(
                err_unlocked.to_string().contains("active listener"),
                "unlocked standalone bind must release flock so lock check reaches active-listener probe, got: {err_unlocked}"
            );
            drop(unlocked_listener);

            // 6. Regular file at socket_path MUST NOT be unlinked.
            let reg_path = run_dir.join("regular.sock");
            fs::write(&reg_path, b"do-not-delete").expect("write regular file");
            let err_reg = bind_unix_socket_0600_locked(&reg_path)
                .err()
                .expect("regular file at socket path must fail closed");
            assert_eq!(err_reg.kind(), io::ErrorKind::AddrInUse);
            assert_eq!(fs::read(&reg_path).unwrap(), b"do-not-delete");

            // 7. Symlink at socket_path, symlink lockfile, hardlink lockfile, and world-writable
            //    lockfile MUST all fail closed and leave targets untouched.
            let target_file = root.join("victim.txt");
            fs::write(&target_file, b"untouched").expect("write victim");
            let sym_sock = run_dir.join("sym.sock");
            std::os::unix::fs::symlink(&target_file, &sym_sock).expect("symlink sock");
            let err_sym = bind_unix_socket_0600_locked(&sym_sock)
                .err()
                .expect("symlink at socket path must fail closed");
            assert_eq!(err_sym.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(&target_file).unwrap(), b"untouched");

            let sym_lock_sock = run_dir.join("symlock.sock");
            let sym_lock = run_dir.join("symlock.sock.lock");
            std::os::unix::fs::symlink(&target_file, &sym_lock).expect("symlink lock");
            assert!(
                bind_unix_socket_0600_locked(&sym_lock_sock).is_err(),
                "symlink lockfile must fail closed via O_NOFOLLOW"
            );
            assert_eq!(fs::read(&target_file).unwrap(), b"untouched");

            let hl_sock = run_dir.join("hardlink.sock");
            let hl_lock = run_dir.join("hardlink.sock.lock");
            fs::hard_link(&target_file, &hl_lock).expect("hardlink lock");
            let err_hl = bind_unix_socket_0600_locked(&hl_sock)
                .err()
                .expect("hardlinked lockfile must fail closed");
            assert_eq!(err_hl.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(&target_file).unwrap(), b"untouched");

            let ww_sock = run_dir.join("worldw.sock");
            let ww_lock = run_dir.join("worldw.sock.lock");
            fs::write(&ww_lock, b"").expect("create ww lock");
            fs::set_permissions(&ww_lock, fs::Permissions::from_mode(0o666)).expect("chmod 0666");
            let err_ww = bind_unix_socket_0600_locked(&ww_sock)
                .err()
                .expect("world-writable lockfile must fail closed");
            assert_eq!(err_ww.kind(), io::ErrorKind::PermissionDenied);

            // 8. Bare relative filename (empty parent) fails cleanly with InvalidInput.
            let err_rel = bind_unix_socket_0600_locked(Path::new("bare.sock"))
                .err()
                .expect("empty parent must fail closed");
            assert_eq!(err_rel.kind(), io::ErrorKind::InvalidInput);
        });

        // 9. Post-bind failure (UnixListener::from_std outside a Tokio runtime) must clean up
        //    the newly bound socket inode instead of leaking a stale/permissive socket on disk.
        let outside_rt_sock = run_dir.join("no-rt.sock");
        assert!(
            bind_unix_socket_0600_locked(&outside_rt_sock).is_err(),
            "from_std outside Tokio runtime must return Err"
        );
        assert!(
            fs::symlink_metadata(&outside_rt_sock).is_err(),
            "post-bind error must unlink newly created socket cleanly"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn socket_lock_and_guard_drop_release_flock_while_duplicated_fd_remains_open() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let tmp_base = if std::env::temp_dir().as_os_str().len() > 50 && Path::new("/tmp").is_dir()
        {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = TempDirGuard(tmp_base.join(format!(
            "cx-flk-{}-{}",
            std::process::id(),
            crate::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "cafef00d".to_string())
                .chars()
                .take(8)
                .collect::<String>()
        )));
        let _ = fs::remove_dir_all(&root.0);
        let run_dir = root.0.join("run");
        let sock_path = run_dir.join("daemon.sock");
        let lock_path = socket_lock_path(&sock_path).expect("lock path");
        let euid = current_euid();
        let rt = build_tokio_runtime(1).expect("tokio rt");

        rt.block_on(async {
            // Armed guard drop must release flock via LOCK_UN even if a duplicate FD referencing
            // the same kernel open file description is still open (models concurrent fork/spawn).
            let (listener1, guard1) =
                bind_unix_socket_0600_locked(&sock_path).expect("armed bind");
            let dup_fd1 = guard1
                ._lock_file
                .0
                .try_clone()
                .expect("clone armed lock fd");
            drop(listener1);
            drop(guard1);
            assert!(
                fs::symlink_metadata(&sock_path).is_err(),
                "armed drop must unlink bound socket before unlocking"
            );

            // Re-acquiring immediately while `dup_fd1` is still open must succeed.
            let (listener2, guard2) = bind_unix_socket_0600_locked(&sock_path)
                .expect("re-bind must succeed immediately while inherited dup fd is still open");
            // Closing the old duplicated open file description must NOT disturb `guard2`'s lock.
            drop(dup_fd1);
            let err_lock_direct = acquire_socket_lock_file(&lock_path, euid)
                .err()
                .expect("closing old dup fd must not release guard2's flock");
            assert_eq!(err_lock_direct.kind(), io::ErrorKind::AddrInUse);
            assert!(
                err_lock_direct.to_string().contains("already held"),
                "expected flock contention error, got: {err_lock_direct}"
            );
            let err_still_locked = bind_unix_socket_0600_locked(&sock_path)
                .err()
                .expect("concurrent locked bind must still hit guard2's flock");
            assert_eq!(err_still_locked.kind(), io::ErrorKind::AddrInUse);
            assert!(
                err_still_locked.to_string().contains("already held"),
                "expected flock contention rather than listener probe, got: {err_still_locked}"
            );

            // Disarmed guard drop (`bind_unix_socket_0600` path) must also release flock via LOCK_UN.
            let dup_fd2 = guard2
                ._lock_file
                .0
                .try_clone()
                .expect("clone disarmed lock fd");
            guard2.disarm();
            let lock3 = acquire_socket_lock_file(&lock_path, euid)
                .expect("disarmed guard drop must release flock despite open dup fd");
            drop(dup_fd2);
            drop(lock3);
            drop(listener2);
        });
    }
}
