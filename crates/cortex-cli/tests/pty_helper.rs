//! Real controlling-terminal (`/dev/tty`) PTY test harness (`libc::openpty` + `setsid` + `TIOCSCTTY`)
//! and true headless (`setsid` without controlling TTY) runner for HITL CLI integration tests (`#5`).

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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
        let (deadline, mut accum, mut buf) = (Instant::now() + Duration::from_secs(15), String::new(), [0u8; 512]);
        while !done_bg.load(Ordering::Acquire) && Instant::now() < deadline {
            let mut pfd = libc::pollfd { fd: master_fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: `pfd` points to a valid single `pollfd` for open `master_fd`.
            if unsafe { libc::poll(&mut pfd, 1, 25) } <= 0 {
                continue;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                match master_file.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        accum.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if let Some(pin) = extract_prompt_pin(&accum) {
                            let _ = master_file.write_all(format!("{pin}\n").as_bytes());
                            let _ = master_file.flush();
                            accum.clear();
                        }
                    }
                }
            } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                break;
            }
        }
    });

    if let Some(bytes) = stdin_bytes
        && let Some(mut child_in) = child.stdin.take()
    {
        let _ = child_in.write_all(bytes);
    }
    let output = child.wait_with_output().expect("wait child on PTY");
    done.store(true, Ordering::Release);
    drop(slave_file);
    let _ = responder.join();
    output
}

/// Spawn `cmd` in a detached session (`setsid`, NO controlling `/dev/tty`) for fail-closed `EXIT 78` tests.
pub fn run_headless_no_tty(cmd: &mut Command) -> Output {
    cmd.stdin(Stdio::null());
    // SAFETY: `setsid()` is async-signal-safe and detaches child from any controlling TTY.
    unsafe {
        cmd.pre_exec(|| if libc::setsid() == -1 { Err(io::Error::last_os_error()) } else { Ok(()) });
    }
    cmd.output().expect("spawn detached non-TTY child")
}
