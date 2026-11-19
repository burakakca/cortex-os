//! Minimal zero-dependency POSIX `libc::termios` raw-mode RAII guard and `TIOCGWINSZ` query.

#![deny(unsafe_op_in_unsafe_fn)]

use std::io::{self, Write};
use std::os::fd::RawFd;

pub struct RawTerminalGuard {
    fd: RawFd,
    original: libc::termios,
    active: bool,
}

impl RawTerminalGuard {
    /// Enter raw terminal mode on `fd` (typically `libc::STDIN_FILENO`), switching to the
    /// alternate screen buffer (`\x1b[?1049h`) and hiding the cursor (`\x1b[?25l`).
    pub fn enter(fd: RawFd) -> io::Result<Self> {
        // SAFETY: `isatty(fd)` only inspects the descriptor without dereferencing pointers.
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interactive TUI requires a TTY terminal (use `--snapshot` in headless mode)",
            ));
        }

        // SAFETY: `termios` is POD; zeroed initialization before `tcgetattr` is valid.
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

        // SAFETY: `tcsetattr` applies the modified `raw` termios state to `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?1049h\x1b[?25l");
        let _ = stdout.flush();

        Ok(Self {
            fd,
            original,
            active: true,
        })
    }

    pub fn restore_now(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        // SAFETY: Restores the previously captured `original` termios struct on `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original);
        }
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?1049l\x1b[?25h");
        let _ = stdout.flush();
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Query terminal dimensions `(cols, rows)` via `TIOCGWINSZ`, falling back to `(80, 24)`.
pub fn query_terminal_size(fd: RawFd) -> (u16, u16) {
    // SAFETY: `winsize` is plain-old-data.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `ioctl(TIOCGWINSZ)` writes `struct winsize` into `ws`.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col, ws.ws_row)
    } else {
        (80, 24)
    }
}
