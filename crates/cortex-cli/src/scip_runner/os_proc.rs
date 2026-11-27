//! Zero-`unsafe` process-group isolation, `setsid()` controlling-terminal detachment,
//! process-group `SIGKILL`, and cancellable `poll(2)` pipe draining backed by `cortex-sys::proc`
//! (`#31`, `#43`, `H20`).

#![forbid(unsafe_code)]

use cortex_sys::proc::PollReadiness;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Configure `cmd` so the spawned child runs in its own dedicated process group (`pgid == pid`).
///
/// When `detach_session` is `true`, calls `setsid(2)` in `pre_exec` via `cortex-sys::proc`.
/// When `false`, uses `CommandExt::process_group(0)`.
pub(crate) fn configure_isolated_process_group(cmd: &mut Command, detach_session: bool) {
    cortex_sys::proc::configure_isolated_process_group(cmd, detach_session);
}

/// Send `SIGKILL` to the entire dedicated process group `-pgid` (`pgid > 1`).
pub(crate) fn kill_process_group_sigkill(pgid: u32) {
    cortex_sys::proc::kill_process_group_sigkill(pgid);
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
    const POLL_SLICE_MS: i32 = 25;
    const POST_EXIT_IDLE_POLLS_MAX: u32 = 8; // 200ms of silence after parent exited

    let fd = reader.as_raw_fd();
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    let mut post_exit_idle_polls = 0u32;

    loop {
        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
            break;
        }
        match cortex_sys::proc::poll_fd_readable(fd, POLL_SLICE_MS) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
            Ok(PollReadiness::Timeout) => {
                if child_exited.load(Ordering::Acquire) {
                    post_exit_idle_polls = post_exit_idle_polls.saturating_add(1);
                    if post_exit_idle_polls >= POST_EXIT_IDLE_POLLS_MAX {
                        break;
                    }
                }
            }
            Ok(PollReadiness::ReadableOrHup) => match reader.read(&mut buf) {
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
            },
            Ok(PollReadiness::ClosedOrError) => break,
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
