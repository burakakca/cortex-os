//! Unix Domain Socket peer credential inspection and inherited socket activation.

use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
const SD_LISTEN_FDS_START: RawFd = 3;

#[cfg(unix)]
static SYSTEMD_SOCKET_ACTIVATED: AtomicBool = AtomicBool::new(false);

/// Kernel-authenticated Unix Domain Socket peer credentials (`UID` and optional `PID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCreds {
    pub uid: u32,
    pub pid: Option<u32>,
}

/// Read kernel-authenticated peer UID on a raw UDS descriptor (`LOCAL_PEERCRED` on macOS,
/// `SO_PEERCRED` on Linux).
#[cfg(target_os = "macos")]
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    const SOL_LOCAL_LEVEL: libc::c_int = 0;
    // SAFETY: `libc::xucred` is plain-old-data; all-zero initialization is valid.
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let expected_len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let mut len = expected_len;
    // SAFETY: `getsockopt(LOCAL_PEERCRED)` writes at most `len` bytes into `cred` and updates `len`.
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
    if len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("getsockopt(LOCAL_PEERCRED) returned {len} bytes, expected {expected_len}"),
        ));
    }
    Ok(cred.cr_uid)
}

/// Read kernel-authenticated peer UID on a raw UDS descriptor (`SO_PEERCRED` on Linux).
#[cfg(target_os = "linux")]
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    Ok(peer_credentials(fd)?.uid)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn peer_uid(_fd: RawFd) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer credential verification unsupported on this OS",
    ))
}

/// Read kernel-authenticated peer PID on a raw UDS descriptor (`LOCAL_PEERPID` on macOS,
/// `SO_PEERCRED.pid` on Linux). Maps `pid <= 0` to `None`.
#[cfg(target_os = "macos")]
pub fn peer_pid(fd: RawFd) -> io::Result<Option<u32>> {
    const SOL_LOCAL_LEVEL: libc::c_int = 0;
    let mut pid: libc::pid_t = 0;
    let expected_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let mut len = expected_len;
    // SAFETY: `getsockopt(LOCAL_PEERPID)` writes at most `sizeof(pid_t)` into `pid` on a valid UDS fd.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL_LEVEL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("getsockopt(LOCAL_PEERPID) returned {len} bytes, expected {expected_len}"),
        ));
    }
    Ok((pid > 0).then_some(pid as u32))
}

/// Read kernel-authenticated peer PID on a raw UDS descriptor (`SO_PEERCRED.pid` on Linux).
#[cfg(target_os = "linux")]
pub fn peer_pid(fd: RawFd) -> io::Result<Option<u32>> {
    Ok(peer_credentials(fd)?.pid)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn peer_pid(_fd: RawFd) -> io::Result<Option<u32>> {
    Ok(None)
}

/// Read both kernel-authenticated peer UID and optional peer PID on a raw UDS descriptor.
#[cfg(target_os = "macos")]
pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCreds> {
    let uid = peer_uid(fd)?;
    let pid = peer_pid(fd)?;
    Ok(PeerCreds { uid, pid })
}

/// Read both kernel-authenticated peer UID and optional peer PID on a raw UDS descriptor.
#[cfg(target_os = "linux")]
pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCreds> {
    // SAFETY: `libc::ucred` is plain-old-data; all-zero initialization is valid.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let expected_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected_len;
    // SAFETY: `getsockopt(SO_PEERCRED)` writes `struct ucred` into `cred` and updates `len`.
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
    if len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("getsockopt(SO_PEERCRED) returned {len} bytes, expected {expected_len}"),
        ));
    }
    Ok(PeerCreds {
        uid: cred.uid,
        pid: (cred.pid > 0).then_some(cred.pid as u32),
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn peer_credentials(_fd: RawFd) -> io::Result<PeerCreds> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer credential verification unsupported on this OS",
    ))
}

#[cfg(unix)]
fn validate_and_set_cloexec_unix_socket(raw_fd: RawFd) -> io::Result<()> {
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative socket file descriptor",
        ));
    }
    // SAFETY: `libc::stat` is plain-old-data; all-zero initialization is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` writes descriptor metadata into `st` without dereferencing invalid pointers.
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inherited file descriptor is not a Unix socket (S_IFSOCK check failed)",
        ));
    }

    // SAFETY: `fcntl(F_GETFD)` reads descriptor flags for the validated open `raw_fd`.
    let fd_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl(F_SETFD)` sets `FD_CLOEXEC` on the validated open `raw_fd`.
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Adopt an inherited listening Unix Domain Socket descriptor (e.g., `systemd` `LISTEN_FDS`
/// FD 3 or `launchd` `launch_activate_socket`), verifying `S_IFSOCK` and setting `FD_CLOEXEC`.
///
/// # Safety
/// The caller must guarantee sole, unique ownership of `raw_fd` so wrapping it via
/// `UnixListener::from_raw_fd` cannot alias or double-close any other live descriptor.
#[cfg(unix)]
unsafe fn adopt_inherited_unix_listener(raw_fd: RawFd) -> io::Result<UnixListener> {
    validate_and_set_cloexec_unix_socket(raw_fd)?;
    // SAFETY: Caller contract guarantees sole ownership of the validated `S_IFSOCK` descriptor.
    Ok(unsafe { UnixListener::from_raw_fd(raw_fd) })
}

/// Safely adopt an [`OwnedFd`] as a listening Unix Domain Socket after verifying `S_IFSOCK` and
/// setting `FD_CLOEXEC` (I/O-safe ownership transfer; auto-closes `fd` on validation error).
#[cfg(unix)]
pub fn adopt_owned_unix_listener(fd: OwnedFd) -> io::Result<UnixListener> {
    validate_and_set_cloexec_unix_socket(fd.as_raw_fd())?;
    Ok(UnixListener::from(fd))
}

/// Query whether `FD_CLOEXEC` is set on `raw_fd` via `fcntl(F_GETFD)`.
#[cfg(unix)]
pub fn fd_has_cloexec(raw_fd: RawFd) -> io::Result<bool> {
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative file descriptor",
        ));
    }
    // SAFETY: `fcntl(F_GETFD)` inspects descriptor flags without dereferencing any pointer.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((flags & libc::FD_CLOEXEC) != 0)
}

/// Activate an inherited listening Unix socket passed by `systemd` (`LISTEN_FDS` / `LISTEN_PID`,
/// encapsulating `SD_LISTEN_FDS_START = 3` internally with at-most-once adoption).
#[cfg(unix)]
pub fn activate_systemd_socket() -> io::Result<Option<UnixListener>> {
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
    if SYSTEMD_SOCKET_ACTIVATED.swap(true, Ordering::AcqRel) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "systemd inherited socket descriptor already adopted",
        ));
    }
    // SAFETY: `LISTEN_FDS >= 1` and matching `LISTEN_PID` indicate systemd transferred sole
    // ownership of `SD_LISTEN_FDS_START` (FD 3) to this process, and `SYSTEMD_SOCKET_ACTIVATED`
    // enforces at-most-once adoption.
    match unsafe { adopt_inherited_unix_listener(SD_LISTEN_FDS_START) } {
        Ok(listener) => {
            for extra_offset in 1..count {
                if let Ok(extra_fd) = RawFd::try_from(SD_LISTEN_FDS_START as usize + extra_offset) {
                    // SAFETY: Extra `LISTEN_FDS` descriptors beyond the primary socket are uniquely
                    // owned by this process and closed once here.
                    unsafe {
                        libc::close(extra_fd);
                    }
                }
            }
            Ok(Some(listener))
        }
        Err(err) => {
            SYSTEMD_SOCKET_ACTIVATED.store(false, Ordering::Release);
            Err(err)
        }
    }
}

/// Activate a named listening Unix socket from macOS `launchd` (`Sockets` dictionary).
#[cfg(target_os = "macos")]
pub fn activate_launchd_socket(socket_name: &str) -> io::Result<UnixListener> {
    use std::ffi::CString;

    // SAFETY: `launch_activate_socket` is part of Apple's `libSystem` (`<launch.h>`) with C ABI.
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
    // SAFETY: `cname` is a valid NUL-terminated C string; `fds_ptr` and `cnt` are valid out-params.
    let rc = unsafe { launch_activate_socket(cname.as_ptr(), &mut fds_ptr, &mut cnt) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if fds_ptr.is_null() || cnt == 0 {
        if !fds_ptr.is_null() {
            // SAFETY: `fds_ptr` was heap-allocated by `launch_activate_socket` and must be freed.
            unsafe {
                libc::free(fds_ptr.cast::<libc::c_void>());
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "launch_activate_socket returned 0 descriptors",
        ));
    }
    // SAFETY: On success with non-null `fds_ptr` and `cnt > 0`, `launch_activate_socket` returns
    // a heap-allocated array of `cnt` valid `c_int` file descriptors.
    let fds = unsafe { std::slice::from_raw_parts(fds_ptr, cnt) };
    let primary_fd = fds[0];
    for &extra_fd in &fds[1..] {
        // SAFETY: Each extra descriptor returned by `launch_activate_socket` is uniquely owned
        // by this process and closed once here.
        unsafe {
            libc::close(extra_fd);
        }
    }
    // SAFETY: `fds_ptr` was allocated by `launch_activate_socket` via `malloc` and is freed once.
    unsafe {
        libc::free(fds_ptr.cast::<libc::c_void>());
    }
    // SAFETY: `primary_fd` was returned with sole ownership by `launch_activate_socket`.
    match unsafe { adopt_inherited_unix_listener(primary_fd) } {
        Ok(listener) => Ok(listener),
        Err(err) => {
            if primary_fd >= 0 {
                // SAFETY: `adopt_inherited_unix_listener` returned `Err` before taking ownership,
                // so closing `primary_fd` once here prevents leaking the launchd descriptor.
                unsafe {
                    libc::close(primary_fd);
                }
            }
            Err(err)
        }
    }
}

/// Stub on non-macOS platforms where `launchd` socket activation does not exist.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn activate_launchd_socket(_socket_name: &str) -> io::Result<UnixListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "launchd socket activation is only supported on macOS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uid::current_euid;
    use std::fs::{self, File};
    use std::os::unix::net::UnixStream;

    #[test]
    fn peer_credentials_verified_on_uds_pair_and_rejects_bad_fd() {
        let (a, _b) = UnixStream::pair().expect("uds pair");
        let creds = peer_credentials(a.as_raw_fd()).expect("peer_credentials");
        assert_eq!(creds.uid, current_euid());
        assert_eq!(creds.pid, Some(std::process::id()));
        assert_eq!(peer_uid(a.as_raw_fd()).expect("peer_uid"), current_euid());
        assert_eq!(
            peer_pid(a.as_raw_fd()).expect("peer_pid"),
            Some(std::process::id())
        );
        assert!(peer_credentials(-1).is_err());
    }

    #[test]
    fn adopt_owned_unix_listener_validates_socket_and_sets_cloexec() {
        let dir = std::env::temp_dir().join(format!("cx-sys-uds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // Regular file OwnedFd MUST be rejected by S_IFSOCK check (and auto-closed).
        let reg = dir.join("not_a_socket.txt");
        fs::write(&reg, b"hi").expect("write");
        let reg_file = File::open(&reg).expect("open");
        let err = adopt_owned_unix_listener(OwnedFd::from(reg_file))
            .expect_err("non-socket must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Bound UnixListener OwnedFd succeeds and sets FD_CLOEXEC.
        let sock = dir.join("test.sock");
        let bound = UnixListener::bind(&sock).expect("bind");
        let adopted = adopt_owned_unix_listener(OwnedFd::from(bound)).expect("adopt socket");
        assert!(
            fd_has_cloexec(adopted.as_raw_fd()).expect("query FD_CLOEXEC"),
            "FD_CLOEXEC must be set"
        );
        drop(adopted);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn activate_systemd_socket_returns_none_when_unset() {
        if std::env::var_os("LISTEN_FDS").is_none() {
            assert!(activate_systemd_socket().expect("unset LISTEN_FDS").is_none());
        }
    }
}
