//! Zero-`unsafe` TUI terminal raw-mode guard and `TIOCGWINSZ` size query backed by `cortex-sys::tty`.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::os::fd::RawFd;

pub struct RawTerminalGuard {
    inner: cortex_sys::tty::RawTerminalGuard,
}

impl RawTerminalGuard {
    /// Enter raw terminal mode on `fd` (typically `libc::STDIN_FILENO`), switching to the
    /// alternate screen buffer (`\x1b[?1049h`) and hiding the cursor (`\x1b[?25l`).
    pub fn enter(fd: RawFd) -> io::Result<Self> {
        let inner = cortex_sys::tty::RawTerminalGuard::enter(fd)?;
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?1049h\x1b[?25l");
        let _ = stdout.flush();
        Ok(Self { inner })
    }

    pub fn restore_now(&mut self) {
        if self.inner.restore_now() {
            let mut stdout = io::stdout();
            let _ = stdout.write_all(b"\x1b[?1049l\x1b[?25h");
            let _ = stdout.flush();
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Query terminal dimensions `(cols, rows)` via `TIOCGWINSZ`, falling back to `(80, 24)`.
pub fn query_terminal_size(fd: RawFd) -> (u16, u16) {
    cortex_sys::tty::terminal_size(fd).unwrap_or((80, 24))
}
