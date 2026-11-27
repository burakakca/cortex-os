//! POSIX `termios` raw-mode RAII guard and `TIOCGWINSZ` terminal dimension query.

use std::io;
#[cfg(unix)]
use std::os::fd::RawFd;

/// RAII guard that places a POSIX TTY file descriptor into raw mode and restores the
/// original `termios` state deterministically on [`Self::restore_now`] or [`Drop`].
#[cfg(unix)]
pub struct RawTerminalGuard {
    fd: RawFd,
    original: libc::termios,
    active: bool,
}

#[cfg(unix)]
impl RawTerminalGuard {
    /// Enter raw terminal mode on `fd` (typically `libc::STDIN_FILENO`).
    pub fn enter(fd: RawFd) -> io::Result<Self> {
        // SAFETY: `isatty(fd)` only inspects the descriptor without dereferencing pointers.
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interactive TUI requires a TTY terminal (use `--snapshot` in headless mode)",
            ));
        }

        // SAFETY: `libc::termios` is plain-old-data; all-zero initialization before `tcgetattr` is valid.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `tcgetattr` populates `original` for the validated TTY `fd`.
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut raw = original;
        raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
        raw.c_cflag |= libc::CS8;
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 1;

        // SAFETY: `tcsetattr` applies the valid `raw` termios struct to `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            fd,
            original,
            active: true,
        })
    }

    /// Restore the saved `termios` state immediately if still active.
    pub fn restore_now(&mut self) -> bool {
        if !self.active {
            return false;
        }
        self.active = false;
        // SAFETY: Restores the previously captured `original` termios struct on `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original);
        }
        true
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Query terminal dimensions `(cols, rows)` via `TIOCGWINSZ`, returning `None` if unavailable.
#[cfg(unix)]
pub fn terminal_size(fd: RawFd) -> Option<(u16, u16)> {
    // SAFETY: `libc::winsize` is plain-old-data; all-zero initialization is valid.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `ioctl(TIOCGWINSZ)` writes `struct winsize` into `ws` when `fd` is a TTY.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}
