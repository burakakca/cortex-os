//! Minimal POSIX process-group isolation, `setsid()` controlling-terminal detachment,
//! process-group `SIGKILL`, and cancellable `poll(2)` pipe draining (`#31`, `#43`).

#![deny(unsafe_op_in_unsafe_fn)]

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Configure `cmd` so the spawned child runs in its own dedicated process group (`pgid == pid`).
///
/// When `detach_session` is `true`, calls `setsid(2)` in `pre_exec` (which creates both a new
/// session detached from any controlling `/dev/tty` AND a new process group with `pgid == pid`).
/// When `false`, uses safe `CommandExt::process_group(0)`.
pub(crate) fn configure_isolated_process_group(cmd: &mut Command, detach_session: bool) {
    if detach_session {
        // SAFETY: `libc::setsid()` is async-signal-safe per POSIX.1-2008 and operates solely on
        // the freshly forked child process before `execve`. We intentionally omit
        // `process_group(0)` here because `setsid()` fails with EPERM if the child is already a
        // process group leader.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    } else {
        cmd.process_group(0);
    }
}

/// Send `SIGKILL` to the entire dedicated process group `-pgid` (`pgid > 1`).
pub(crate) fn kill_process_group_sigkill(pgid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pgid)
        && pid > 1
    {
        // SAFETY: Negative `pid` targets only the child's dedicated process group created via
        // `configure_isolated_process_group`, terminating background grandchildren that inherited
        // stdout/stderr pipes.
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
    }
}

/// Drain a child pipe up to `cap` retained bytes using `poll(2)` so the reader exits promptly and
/// drops/closes the pipe FD on `cancel`, overall `deadline`, or post-exit idle silence if a
/// rogue grandchild escaped the process group while keeping pipe write FDs open.
pub(crate) fn read_pipe_bounded_cancellable<R: Read + AsRawFd>(
    mut reader: R,
    cap: usize,
    cancel: Arc<AtomicBool>,
    child_exited: Arc<AtomicBool>,
    deadline: Instant,
) -> Vec<u8> {
    const POLL_SLICE_MS: libc::c_int = 25;
    const POST_EXIT_IDLE_POLLS_MAX: u32 = 8; // 200ms of silence after parent exited

    let fd = reader.as_raw_fd();
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    let mut post_exit_idle_polls = 0u32;

    loop {
        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
            break;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid stack-allocated `pollfd` array of length 1 for `fd`, which is
        // owned by `reader` for the entire lifetime of this function.
        let rc = unsafe { libc::poll(&mut pfd, 1, POLL_SLICE_MS) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            if child_exited.load(Ordering::Acquire) {
                post_exit_idle_polls = post_exit_idle_polls.saturating_add(1);
                if post_exit_idle_polls >= POST_EXIT_IDLE_POLLS_MAX {
                    break;
                }
            }
            continue;
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    post_exit_idle_polls = 0;
                    if kept.len() < cap {
                        let take = (cap - kept.len()).min(n);
                        kept.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        } else if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
    }

    drop(reader);
    kept
}

/// Compute a safe reader deadline slightly past `timeout` so normal runs drain completely while
/// runaway pipes never block indefinitely.
pub(crate) fn pipe_reader_deadline(started: Instant, timeout: Duration) -> Instant {
    started + timeout + Duration::from_secs(2)
}
