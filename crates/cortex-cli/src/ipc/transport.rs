//! Hardened `0600` UDS socket activation (`launchd` `Sockets`, `systemd --user` `LISTEN_FDS`,
//! direct `0600` bind), kernel peer UID verification (`LOCAL_PEERCRED` / `SO_PEERCRED`),
//! `ws_cap.token` `O_NOFOLLOW` I/O, and framed newline-delimited JSON transport.

#![forbid(unsafe_code)]

use super::{current_euid, MAX_IPC_FRAME_BYTES};
use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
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
        // L12: Enforce strict `0700` permissions on pre-existing UDS parent directories before `bind()`.
        if (meta.mode() & 0o777) != 0o700 {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            let verified = fs::symlink_metadata(parent)?;
            if verified.file_type().is_symlink()
                || !verified.is_dir()
                || verified.uid() != euid
                || (verified.mode() & 0o777) != 0o700
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "UDS parent directory permissions {:o} != 0700",
                        verified.mode() & 0o777
                    ),
                ));
            }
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
}
