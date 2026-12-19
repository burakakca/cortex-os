//! Real controlling-terminal (`/dev/tty`) PTY test harness (`libc::openpty` + `setsid` + `TIOCSCTTY`)
//! and true headless (`setsid` without controlling TTY) runner for HITL CLI integration tests (`#5`).

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// If the caller did not explicitly isolate `CORTEX_HOME` or `CORTEX_NEURAL_MODEL_DIR`,
/// point `CORTEX_NEURAL_MODEL_DIR` at an intentionally absent path so debug test subprocesses
/// select `DeterministicEmbedder` in < 1 ms instead of hashing a live host 470 MB model (`DF-14`).
fn ensure_hermetic_model_env(cmd: &mut Command) {
    let has_explicit_isolation = cmd.get_envs().any(|(k, v)| {
        v.is_some()
            && (k == OsStr::new("CORTEX_HOME") || k == OsStr::new("CORTEX_NEURAL_MODEL_DIR"))
    });
    if !has_explicit_isolation {
        cmd.env(
            "CORTEX_NEURAL_MODEL_DIR",
            std::env::temp_dir().join("cortex-test-absent-neural-model"),
        );
    }
}

fn extract_prompt_pin(buf: &str) -> Option<String> {
    let marker = "Enter 4-digit PIN [";
    let start = buf.find(marker)? + marker.len();
    let rest = buf.get(start..)?;
    let end = rest.find(']')?;
    let pin = &rest[..end];
    (pin.len() == 4 && pin.bytes().all(|b| b.is_ascii_digit())).then(|| pin.to_string())
}

/// Spawn `cmd` attached to a real controlling PTY (`/dev/tty`), answer any 4-digit PIN prompt
/// emitted on `/dev/tty`, and capture clean piped stdout/stderr/exit status.
pub fn run_with_pty_pin(cmd: &mut Command) -> Output {
    run_with_pty_pin_and_stdin(cmd, None)
}

/// Same as [`run_with_pty_pin`], while also piping optional `stdin_bytes` to the child's stdin.
pub fn run_with_pty_pin_and_stdin(cmd: &mut Command, stdin_bytes: Option<&[u8]>) -> Output {
    run_with_pty_pin_capturing_tty(cmd, stdin_bytes).0
}

/// Same as [`run_with_pty_pin_and_stdin`], also returning everything written by the child to its
/// controlling `/dev/tty` (useful for verifying pre-PIN review evidence and non-leakage to stdout).
pub fn run_with_pty_pin_capturing_tty(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
) -> (Output, String) {
    ensure_hermetic_model_env(cmd);
    let (mut master_fd, mut slave_fd): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: `openpty` writes two newly allocated open FDs on return code 0.
    let rc = unsafe {
        libc::openpty(&mut master_fd, &mut slave_fd, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
    };
    assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
    // SAFETY: `master_fd` and `slave_fd` are valid owned FDs returned by `openpty`.
    let (mut master_file, slave_file) = unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };

    cmd.stdin(if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: pre_exec calls async-signal-safe syscalls to attach `slave_fd` as child `/dev/tty`.
    unsafe {
        cmd.pre_exec(move || {
            libc::close(master_fd);
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0 as libc::c_int) == -1 {
                return Err(io::Error::last_os_error());
            }
            libc::close(slave_fd);
            Ok(())
        });
    }

    let mut child = cmd.spawn().expect("spawn child attached to PTY");
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let responder = thread::spawn(move || {
        // Keep `master_file` alive until the child exits (`done_bg`), preventing macOS/POSIX
        // from delivering premature `SIGHUP` when the child takes > 15s (`DF-14`).
        let deadline = Instant::now() + Duration::from_secs(120);
        let (mut accum, mut full_tty_bytes, mut buf, mut pty_open) =
            (String::new(), Vec::new(), [0u8; 512], true);
        while !done_bg.load(Ordering::Acquire) && Instant::now() < deadline {
            if !pty_open {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            let mut pfd = libc::pollfd { fd: master_fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: `pfd` points to a valid single `pollfd` for open `master_fd`.
            if unsafe { libc::poll(&mut pfd, 1, 25) } <= 0 {
                continue;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                match master_file.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        pty_open = false;
                    }
                    Ok(n) => {
                        full_tty_bytes.extend_from_slice(&buf[..n]);
                        accum.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if let Some(pin) = extract_prompt_pin(&accum) {
                            let _ = master_file.write_all(format!("{pin}\n").as_bytes());
                            let _ = master_file.flush();
                            accum.clear();
                        }
                    }
                }
            } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                pty_open = false;
            }
        }
        drop(master_file);
        String::from_utf8_lossy(&full_tty_bytes).into_owned()
    });

    if let Some(bytes) = stdin_bytes
        && let Some(mut child_in) = child.stdin.take()
    {
        let _ = child_in.write_all(bytes);
    }
    let output = child.wait_with_output().expect("wait child on PTY");
    done.store(true, Ordering::Release);
    drop(slave_file);
    let tty_transcript = responder.join().unwrap_or_default();
    (output, tty_transcript)
}

/// Spawn `cmd` in a detached session (`setsid`, NO controlling `/dev/tty`) for fail-closed `EXIT 78` tests.
pub fn run_headless_no_tty(cmd: &mut Command) -> Output {
    ensure_hermetic_model_env(cmd);
    cmd.stdin(Stdio::null());
    // SAFETY: `setsid()` is async-signal-safe and detaches child from any controlling TTY.
    unsafe {
        cmd.pre_exec(|| if libc::setsid() == -1 { Err(io::Error::last_os_error()) } else { Ok(()) });
    }
    cmd.output().expect("spawn detached non-TTY child")
}

/// Spawn interactive `cortex tui` attached to a real controlling PTY (stdin, stdout, and `/dev/tty`
/// bound to the PTY slave), navigate to the HITL Queue tab (`2`), trigger interactive approval (`a`)
/// once `expected_mutation_id` renders, confirm the 4-digit PIN on `/dev/tty`, and quit (`q`) once
/// the post-approval status banner appears. Returns `(child_output, full_pty_transcript)`.
pub fn run_interactive_tui_approve_on_pty(
    cmd: &mut Command,
    expected_mutation_id: &str,
) -> (Output, String) {
    ensure_hermetic_model_env(cmd);
    let (mut master_fd, mut slave_fd): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: `openpty` writes two newly allocated open FDs on return code 0.
    let rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
    // SAFETY: `master_fd` and `slave_fd` are valid owned FDs returned by `openpty`.
    let (mut master_file, slave_file) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: pre_exec calls async-signal-safe syscalls to bind `slave_fd` as controlling TTY,
    // stdin, and stdout for interactive raw-mode `cortex tui`.
    unsafe {
        cmd.pre_exec(move || {
            libc::close(master_fd);
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0 as libc::c_int) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(slave_fd, libc::STDIN_FILENO) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(slave_fd, libc::STDOUT_FILENO) == -1 {
                return Err(io::Error::last_os_error());
            }
            if slave_fd > libc::STDERR_FILENO {
                libc::close(slave_fd);
            }
            Ok(())
        });
    }

    let child = cmd.spawn().expect("spawn interactive cortex tui on PTY");
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let target_mid = expected_mutation_id.to_string();
    let responder = thread::spawn(move || {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Stage {
            WaitOverview,
            WaitHitlQueue,
            WaitPin,
            WaitApproved,
            Done,
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        let (mut stage, mut accum, mut full_tty_bytes, mut buf, mut pty_open) =
            (Stage::WaitOverview, String::new(), Vec::new(), [0u8; 512], true);
        while !done_bg.load(Ordering::Acquire) && Instant::now() < deadline {
            if !pty_open {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            let mut pfd = libc::pollfd {
                fd: master_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` points to a valid single `pollfd` for open `master_fd`.
            if unsafe { libc::poll(&mut pfd, 1, 25) } <= 0 {
                continue;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                match master_file.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        pty_open = false;
                    }
                    Ok(n) => {
                        full_tty_bytes.extend_from_slice(&buf[..n]);
                        accum.push_str(&String::from_utf8_lossy(&buf[..n]));
                        match stage {
                            Stage::WaitOverview => {
                                if accum.contains("CORTEX-OS Admin TUI") {
                                    let _ = master_file.write_all(b"2");
                                    let _ = master_file.flush();
                                    accum.clear();
                                    stage = Stage::WaitHitlQueue;
                                }
                            }
                            Stage::WaitHitlQueue => {
                                if accum.contains(&target_mid) {
                                    let _ = master_file.write_all(b"a");
                                    let _ = master_file.flush();
                                    accum.clear();
                                    stage = Stage::WaitPin;
                                }
                            }
                            Stage::WaitPin => {
                                if let Some(pin) = extract_prompt_pin(&accum) {
                                    let _ = master_file.write_all(format!("{pin}\n").as_bytes());
                                    let _ = master_file.flush();
                                    accum.clear();
                                    stage = Stage::WaitApproved;
                                } else if accum.contains("Status: error:") {
                                    let _ = master_file.write_all(b"q");
                                    let _ = master_file.flush();
                                    accum.clear();
                                    stage = Stage::Done;
                                }
                            }
                            Stage::WaitApproved => {
                                if accum.contains("Status: approved ")
                                    || accum.contains("Status: error:")
                                {
                                    let _ = master_file.write_all(b"q");
                                    let _ = master_file.flush();
                                    accum.clear();
                                    stage = Stage::Done;
                                }
                            }
                            Stage::Done => {}
                        }
                    }
                }
            } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                pty_open = false;
            }
        }
        if stage != Stage::Done && pty_open {
            let _ = master_file.write_all(b"q");
            let _ = master_file.flush();
        }
        drop(master_file);
        String::from_utf8_lossy(&full_tty_bytes).into_owned()
    });

    let output = child.wait_with_output().expect("wait interactive tui on PTY");
    done.store(true, Ordering::Release);
    drop(slave_file);
    let tty_transcript = responder.join().unwrap_or_default();
    (output, tty_transcript)
}
