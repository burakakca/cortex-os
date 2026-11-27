//! POSIX effective user ID lookup.

/// Return the effective user ID (`geteuid(2)`) of the current process.
#[inline]
pub fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: POSIX `geteuid(2)` takes no arguments, is thread-safe, and cannot fail.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::current_euid;

    #[test]
    fn current_euid_is_consistent() {
        assert_eq!(current_euid(), current_euid());
    }
}
