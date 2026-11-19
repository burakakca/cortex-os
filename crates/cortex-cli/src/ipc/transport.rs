//! Hardened `0600` UDS socket activation (`launchd` `Sockets`, `systemd --user` `LISTEN_FDS`,
//! direct `0600` bind), kernel peer UID verification (`LOCAL_PEERCRED` / `SO_PEERCRED`),
//! `ws_cap.token` `O_NOFOLLOW` I/O, and framed newline-delimited JSON transport.

#![deny(unsafe_op_in_unsafe_fn)]

use super::{current_euid, MAX_IPC_FRAME_BYTES, SD_LISTEN_FDS_START};
use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use tokio::net::{UnixListener, UnixStream};

/// Verify kernel peer UID on a raw UDS socket descriptor (`LOCAL_PEERCRED` on macOS,
/// `SO_PEERCRED` on Linux) and ensure it matches `geteuid()`.
pub fn verify_peer_uid_raw_fd(fd: RawFd) -> io::Result<u32> {
    let expected_uid = current_euid();

    #[cfg(target_os = "macos")]
    let peer_uid = {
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

/// Adopt an already-bound listening Unix domain socket FD, validating `S_IFSOCK`, setting
/// `FD_CLOEXEC` + `O_NONBLOCK`, and wrapping it in `tokio::net::UnixListener`.
pub fn adopt_inherited_unix_socket_fd(raw_fd: RawFd) -> io::Result<UnixListener> {
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative socket file descriptor",
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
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
