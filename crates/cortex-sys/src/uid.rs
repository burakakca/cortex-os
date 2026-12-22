//! POSIX effective user ID and authoritative passwd home-directory lookup.

use std::path::PathBuf;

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

/// Resolve the OS-authoritative home directory for `uid` via POSIX `getpwuid_r(3)`.
///
/// Never reads ambient environment variables such as `HOME`. Retries `EINTR` up to a hard bound
/// (`4`), grows its heap buffer on `ERANGE` up to `64 KiB`, and returns `Some(PathBuf)` strictly
/// when the resolved directory is non-empty, absolute, and free of `..` parent-directory segments.
pub fn home_dir_for_uid(uid: u32) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::ffi::{CStr, OsStr};
        use std::io;
        use std::mem::MaybeUninit;
        use std::os::unix::ffi::OsStrExt;
        use std::path::Component;
        use std::ptr;

        const INITIAL_BUF_LEN: usize = 1024;
        const MAX_BUF_LEN: usize = 65_536;
        const MAX_EINTR_RETRIES: usize = 4;

        let mut buf_len = INITIAL_BUF_LEN;
        let mut eintr_retries = 0usize;

        loop {
            let mut pwd = MaybeUninit::<libc::passwd>::zeroed();
            let mut buf = vec![0u8; buf_len];
            let mut result: *mut libc::passwd = ptr::null_mut();

            // SAFETY: `pwd` points to valid zeroed writable memory for `libc::passwd`, `buf`
            // provides `buf.len()` writable bytes for `getpwuid_r(3)`, and `result` receives
            // either NULL or `&mut pwd`. When `rc == 0` and `!result.is_null()` and
            // `!(*result).pw_dir.is_null()`, `pw_dir` points to a NUL-terminated C string backed
            // by `buf`, which stays alive and unmutated while `CStr::from_ptr` copies its bytes.
            let (rc, raw_dir_opt) = unsafe {
                let rc = libc::getpwuid_r(
                    uid,
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                );
                let dir_bytes = if rc == 0 && !result.is_null() {
                    let dir_ptr = (*result).pw_dir;
                    if dir_ptr.is_null() {
                        None
                    } else {
                        Some(CStr::from_ptr(dir_ptr).to_bytes().to_vec())
                    }
                } else {
                    None
                };
                (rc, dir_bytes)
            };

            if rc == 0 {
                let bytes = raw_dir_opt?;
                if bytes.is_empty() {
                    return None;
                }
                let path = PathBuf::from(OsStr::from_bytes(&bytes));
                if !path.is_absolute()
                    || path
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                {
                    return None;
                }
                return Some(path);
            }

            let err_code = if rc == -1 {
                io::Error::last_os_error().raw_os_error().unwrap_or(rc)
            } else {
                rc
            };

            if err_code == libc::EINTR {
                if eintr_retries >= MAX_EINTR_RETRIES {
                    return None;
                }
                eintr_retries += 1;
                continue;
            }

            if err_code == libc::ERANGE {
                if buf_len >= MAX_BUF_LEN {
                    return None;
                }
                buf_len = buf_len.saturating_mul(2).min(MAX_BUF_LEN);
                continue;
            }

            return None;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = uid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{current_euid, home_dir_for_uid};
    use std::path::Component;

    #[test]
    fn current_euid_is_consistent() {
        assert_eq!(current_euid(), current_euid());
    }

    #[cfg(unix)]
    #[test]
    fn home_dir_for_current_euid_is_absolute_and_parent_free() {
        let home = home_dir_for_uid(current_euid())
            .expect("current EUID should have a POSIX passwd home directory");
        assert!(home.is_absolute(), "home must be absolute: {home:?}");
        assert!(
            !home
                .components()
                .any(|c| matches!(c, Component::ParentDir)),
            "home must not contain `..`: {home:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn home_dir_for_unknown_uid_returns_none() {
        assert_eq!(home_dir_for_uid(1_999_999_999), None);
    }
}
