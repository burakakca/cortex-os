//! OS process metadata inspection, environment extraction, process-group isolation,
//! and `poll(2)` pipe readiness.

use std::io;
#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Rich OS process metadata used for layered peer ancestry verification (`C2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub exe_path: Option<String>,
    pub comm: Option<String>,
    pub has_controlling_tty: bool,
    pub start_time_token: Option<u64>,
}

/// Parsed fields from Linux `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxProcStat {
    pub comm: String,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub tty_nr: i32,
    pub starttime: Option<u64>,
}

/// Readiness status returned by [`poll_fd_readable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollReadiness {
    Timeout,
    ReadableOrHup,
    ClosedOrError,
}

/// Parse NUL-delimited `KEY=VALUE\0...` environment bytes into `(key, value)` pairs.
pub fn parse_nul_delimited_environ(raw: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Some(eq_idx) = entry.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&entry[..eq_idx]).into_owned();
            let val = String::from_utf8_lossy(&entry[eq_idx + 1..]).into_owned();
            if !key.is_empty() {
                out.push((key, val));
            }
        }
    }
    out
}

/// Parse macOS `KERN_PROCARGS2` buffer (`argc: i32`, `exec_path\0+`, `argv[0..argc]\0`, `envp\0`)
/// into `(key, value)` environment pairs.
pub fn parse_macos_procargs2_environ(buf: &[u8]) -> Result<Vec<(String, String)>, String> {
    if buf.len() < 4 {
        return Err("KERN_PROCARGS2 buffer shorter than 4 bytes".to_string());
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if !(0..=100_000).contains(&argc) {
        return Err(format!("invalid KERN_PROCARGS2 argc={argc}"));
    }
    let mut pos = 4usize;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    // In XNU `KERN_PROCARGS2`, `exec_path` (starting at byte 4) is NUL-terminated and padded
    // with NULs up to the next pointer-size (`sizeof(usize)`) boundary:
    // `align - (exec_len % align)` total NULs (1..=align). Skip that exact alignment padding
    // when present, or only the single exec_path NUL terminator on unaligned synthetic buffers,
    // so leading empty `argv[0] = ""` NUL bytes are NEVER collapsed into padding (which would
    // shift `argv` consumption into `envp` and erase `CORTEX_ORIGIN_TRACE_ID`).
    let exec_len = pos - 4;
    let align = std::mem::size_of::<usize>();
    let max_exec_nuls = align - (exec_len % align);
    if pos + max_exec_nuls <= buf.len()
        && buf[pos..pos + max_exec_nuls].iter().all(|&b| b == 0)
    {
        pos += max_exec_nuls;
    } else if pos < buf.len() {
        pos += 1;
    }
    // Consume exactly `argc` NUL-terminated strings. An empty `argv[i] == ""` is a single `\0`
    // byte; never collapse consecutive `\0` bytes across `argv`.
    for _ in 0..argc {
        if pos >= buf.len() {
            return Ok(Vec::new());
        }
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    if pos >= buf.len() {
        return Ok(Vec::new());
    }
    Ok(parse_nul_delimited_environ(&buf[pos..]))
}

/// Parse Linux `/proc/<pid>/stat` safely (handling spaces and nested parentheses in `comm`).
pub fn parse_linux_proc_stat(stat_content: &str) -> Option<LinuxProcStat> {
    let open_paren = stat_content.find('(')?;
    let close_paren = stat_content.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }
    let comm = stat_content.get(open_paren + 1..close_paren)?.to_string();
    let after = stat_content.get(close_paren + 1..)?.trim_start();
    let mut fields = after.split_ascii_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<u32>().ok()?;
    let sid = fields.next()?.parse::<u32>().ok()?;
    let tty_nr = fields.next()?.parse::<i32>().ok()?;
    // Field 22 (`starttime`, clock ticks since boot) sits 14 fields past field 7 (`tty_nr`),
    // skipping fields 8..=21 (`tpgid`..=`itrealvalue`).
    let starttime = fields.nth(14).and_then(|token| token.parse::<u64>().ok());
    Some(LinuxProcStat {
        comm,
        ppid,
        pgid,
        sid,
        tty_nr,
        starttime,
    })
}

#[cfg(target_os = "macos")]
fn c_char_array_to_string(arr: &[libc::c_char]) -> Option<String> {
    let len = arr.iter().position(|&c| c == 0).unwrap_or(arr.len());
    if len == 0 {
        return None;
    }
    let bytes: Vec<u8> = arr[..len].iter().map(|&c| c as u8).collect();
    let s = String::from_utf8_lossy(&bytes).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(target_os = "macos")]
fn read_macos_exe_path(pid_i32: libc::c_int) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for `buf.len()` (`PROC_PIDPATHINFO_MAXSIZE`) bytes; `proc_pidpath`
    // writes at most `buf.len()` bytes and returns the byte length (> 0) on success.
    let rc = unsafe {
        libc::proc_pidpath(
            pid_i32,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if rc <= 0 {
        return None;
    }
    let n = (rc as usize).min(buf.len());
    let slice = &buf[..n];
    let trimmed = slice.strip_suffix(b"\0").unwrap_or(slice);
    let s = String::from_utf8_lossy(trimmed).into_owned();
    (!s.is_empty()).then_some(s)
}

/// Inspect OS process metadata (`pid`, `ppid`, `pgid`, `sid`, `uid`, `exe_path`, `comm`,
/// `has_controlling_tty`, `start_time_token`) on macOS via `proc_pidinfo` (`PROC_PIDTBSDINFO`
/// with `PROC_PIDT_SHORTBSDINFO` fallback for root/PID-1), `getsid`, and `proc_pidpath`.
#[cfg(target_os = "macos")]
pub fn read_proc_info(pid: u32) -> io::Result<ProcInfo> {
    let pid_i32 = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID exceeds pid_t range"))?;

    // SAFETY: `libc::proc_bsdinfo` is plain-old-data; all-zero initialization is valid.
    let mut full: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let full_size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `proc_pidinfo(PROC_PIDTBSDINFO)` writes at most `full_size` bytes into `full`.
    let full_rc = unsafe {
        libc::proc_pidinfo(
            pid_i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut full as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            full_size,
        )
    };

    let (ppid, pgid, uid, comm, has_controlling_tty, start_time_token) = if full_rc >= full_size {
        let owner_uid = if full.pbi_uid == 0 || full.pbi_svuid == 0 {
            0
        } else {
            full.pbi_uid
        };
        let comm = c_char_array_to_string(&full.pbi_name)
            .or_else(|| c_char_array_to_string(&full.pbi_comm));
        // On macOS/XNU, `NODEV` is `(dev_t)-1` (`u32::MAX` for `e_tdev`); `0` also means no TTY.
        let has_tty = full.e_tdev != 0 && full.e_tdev != u32::MAX;
        let start_time_token = Some(
            full.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(full.pbi_start_tvusec),
        );
        (
            full.pbi_ppid,
            full.pbi_pgid,
            owner_uid,
            comm,
            has_tty,
            start_time_token,
        )
    } else {
        // Fallback to `PROC_PIDT_SHORTBSDINFO`, which XNU permits on root processes such as PID 1.
        // SAFETY: `libc::proc_bsdshortinfo` is plain-old-data; all-zero initialization is valid.
        let mut short: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        let short_size = std::mem::size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
        // SAFETY: `proc_pidinfo(PROC_PIDT_SHORTBSDINFO)` writes at most `short_size` bytes into `short`.
        let short_rc = unsafe {
            libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                (&mut short as *mut libc::proc_bsdshortinfo).cast::<libc::c_void>(),
                short_size,
            )
        };
        if short_rc <= 0 || short_rc < short_size {
            let err = io::Error::last_os_error();
            return Err(if matches!(err.raw_os_error(), Some(0) | Some(libc::ESRCH)) {
                io::Error::new(io::ErrorKind::NotFound, "process not found in proc_pidinfo")
            } else {
                err
            });
        }
        let owner_uid = if short.pbsi_uid == 0 || short.pbsi_svuid == 0 {
            0
        } else {
            short.pbsi_uid
        };
        let comm = c_char_array_to_string(&short.pbsi_comm);
        (
            short.pbsi_ppid,
            short.pbsi_pgid,
            owner_uid,
            comm,
            false,
            None,
        )
    };

    // SAFETY: POSIX `getsid(pid)` takes a scalar `pid_t` and performs no pointer dereference.
    let sid_raw = unsafe { libc::getsid(pid_i32) };
    let sid = u32::try_from(sid_raw).unwrap_or(0);
    let exe_path = read_macos_exe_path(pid_i32);

    Ok(ProcInfo {
        pid,
        ppid,
        pgid,
        sid,
        uid,
        exe_path,
        comm,
        has_controlling_tty,
        start_time_token,
    })
}

/// Inspect OS process metadata on Linux via `/proc/<pid>` (`stat`, `status`, `exe`).
#[cfg(target_os = "linux")]
pub fn read_proc_info(pid: u32) -> io::Result<ProcInfo> {
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let dir_meta = fs::symlink_metadata(format!("/proc/{pid}"))?;
    let mut stat_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/stat"))?;
    let mut raw_stat = String::new();
    (&mut stat_file).take(4096).read_to_string(&mut raw_stat)?;
    let parsed = parse_linux_proc_stat(&raw_stat)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed /proc stat"))?;

    let mut owner_uid = dir_meta.uid();
    if let Ok(mut status_file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/status"))
    {
        let mut raw_status = String::new();
        if (&mut status_file).take(8192).read_to_string(&mut raw_status).is_ok() {
            for line in raw_status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    // Fields: real, effective, saved-set, filesystem UIDs.
                    if rest
                        .split_ascii_whitespace()
                        .take(3)
                        .any(|tok| tok == "0")
                    {
                        owner_uid = 0;
                    }
                    break;
                }
            }
        }
    }

    let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    Ok(ProcInfo {
        pid,
        ppid: parsed.ppid,
        pgid: parsed.pgid,
        sid: parsed.sid,
        uid: owner_uid,
        exe_path,
        comm: (!parsed.comm.is_empty()).then_some(parsed.comm),
        has_controlling_tty: parsed.tty_nr != 0,
        start_time_token: parsed.starttime,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn read_proc_info(_pid: u32) -> io::Result<ProcInfo> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS process info inspection unsupported on this platform",
    ))
}

/// Read the environment variables of process `pid`, bounded by `max_bytes`.
#[cfg(target_os = "macos")]
pub fn read_proc_environ(pid: u32, max_bytes: usize) -> io::Result<Vec<(String, String)>> {
    let pid_i32 = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID exceeds pid_t range"))?;
    let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_i32];
    let mut size: libc::size_t = 0;
    // SAFETY: Querying buffer size via `sysctl` with `oldp = NULL` writes only to `size`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size == 0 || size > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("KERN_PROCARGS2 size {size} out of bounds (max {max_bytes})"),
        ));
    }
    let mut buf = vec![0u8; size];
    let mut out_size = size;
    // SAFETY: `buf` has capacity and length `out_size`; `sysctl` writes at most `out_size` bytes.
    let rc2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut out_size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(out_size);
    parse_macos_procargs2_environ(&buf)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
}

/// Read the environment variables of process `pid` on Linux via `/proc/<pid>/environ`.
#[cfg(target_os = "linux")]
pub fn read_proc_environ(pid: u32, max_bytes: usize) -> io::Result<Vec<(String, String)>> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/environ"))?;
    let mut buf = Vec::with_capacity(4096);
    (&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("/proc environ exceeded {max_bytes}-byte cap"),
        ));
    }
    Ok(parse_nul_delimited_environ(&buf))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn read_proc_environ(_pid: u32, _max_bytes: usize) -> io::Result<Vec<(String, String)>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS process environ inspection unsupported on this platform",
    ))
}

/// Probe whether process `pid` exists and is signalable by this user (`kill(pid, 0)`).
#[cfg(unix)]
pub fn probe_process_alive(pid: u32) -> io::Result<()> {
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid PID 0"));
    }
    let pid_t = libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID exceeds pid_t range"))?;
    // SAFETY: `kill(pid, 0)` with signal `0` performs an existence/permission probe only.
    let rc = unsafe { libc::kill(pid_t, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Configure `cmd` so the spawned child runs in its own dedicated process group (`pgid == pid`).
///
/// When `detach_session` is `true`, calls `setsid(2)` in `pre_exec` (creating both a new
/// session detached from any controlling `/dev/tty` and a new process group with `pgid == pid`).
/// When `false`, uses safe `CommandExt::process_group(0)`.
#[cfg(unix)]
pub fn configure_isolated_process_group(cmd: &mut Command, detach_session: bool) {
    if detach_session {
        // SAFETY: `libc::setsid()` is async-signal-safe per POSIX.1-2008 and operates solely on
        // the freshly forked child process before `execve`. We omit `process_group(0)` here
        // because `setsid()` fails with EPERM if the child is already a process group leader.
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
#[cfg(unix)]
pub fn kill_process_group_sigkill(pgid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pgid)
        && pid > 1
    {
        // SAFETY: Negative `pid` targets only the child's dedicated process group created via
        // `configure_isolated_process_group`.
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
    }
}

/// Wait up to `timeout_ms` milliseconds for `fd` to become readable or hang up via `poll(2)`.
#[cfg(unix)]
pub fn poll_fd_readable(fd: RawFd, timeout_ms: i32) -> io::Result<PollReadiness> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack-allocated 1-element `pollfd` array; `poll` never
    // dereferences `fd` as a pointer and reports invalid descriptors via `POLLNVAL`.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if rc == 0 {
        return Ok(PollReadiness::Timeout);
    }
    if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        Ok(PollReadiness::ReadableOrHup)
    } else {
        Ok(PollReadiness::ClosedOrError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uid::current_euid;

    #[test]
    fn parses_linux_proc_stat_with_parens_and_spaces() {
        let stat = "12345 (weird (proc) name) S 9876 12340 12300 34816 -1";
        let parsed = parse_linux_proc_stat(stat).expect("parse stat");
        assert_eq!(parsed.comm, "weird (proc) name");
        assert_eq!(parsed.ppid, 9876);
        assert_eq!(parsed.pgid, 12340);
        assert_eq!(parsed.sid, 12300);
        assert_eq!(parsed.tty_nr, 34816);
        assert_eq!(parsed.starttime, None);
    }

    #[test]
    fn parses_linux_proc_stat_field22_starttime_with_nested_parens_and_spaces() {
        // Fields: 1:pid 2:(comm) 3:S 4:ppid 5:pgid 6:sid 7:tty_nr 8..21:(14 fields) 22:starttime 23:vsize 24:rss
        let full_stat = "4242 (my (nested) harness v2) S 1 4240 4200 0 -1 4194304 12 0 1 0 5 3 0 0 20 0 2 0 9876543210 1048576 256";
        let parsed = parse_linux_proc_stat(full_stat).expect("parse full stat");
        assert_eq!(parsed.comm, "my (nested) harness v2");
        assert_eq!(parsed.ppid, 1);
        assert_eq!(parsed.pgid, 4240);
        assert_eq!(parsed.sid, 4200);
        assert_eq!(parsed.tty_nr, 0);
        assert_eq!(parsed.starttime, Some(9_876_543_210));

        // Non-numeric field 22 yields `None` (fails closed for reauth attestation).
        let bad_starttime_stat = "4242 (harness) S 1 4240 4200 0 -1 4194304 12 0 1 0 5 3 0 0 20 0 2 0 not_a_number 1048576 256";
        let parsed_bad = parse_linux_proc_stat(bad_starttime_stat).expect("parse bad starttime");
        assert_eq!(parsed_bad.starttime, None);
    }

    #[test]
    fn parses_procargs2_and_nul_environ() {
        let mut procargs = Vec::new();
        procargs.extend_from_slice(&2i32.to_ne_bytes());
        procargs.extend_from_slice(
            b"/usr/bin/cortex\0\0\0cortex\0serve\0\0FOO=1\0CORTEX_ORIGIN_TRACE_ID=trace-sys\0\0",
        );
        let env = parse_macos_procargs2_environ(&procargs).expect("parse procargs2");
        assert!(env.iter().any(|(k, v)| k == "FOO" && v == "1"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "CORTEX_ORIGIN_TRACE_ID" && v == "trace-sys"));
    }

    #[test]
    fn parses_procargs2_with_empty_argv_slots_preserving_origin_trace() {
        let align = std::mem::size_of::<usize>();
        // Test real XNU pointer-aligned padding across multiple exec_path lengths (mod 8 residues)
        // with empty leading, middle, and all-empty argv slots before CORTEX_ORIGIN_TRACE_ID.
        for exec_path in [
            b"/bin/cat".as_slice(),          // len 8  (mod 8 = 0 -> 8 pad NULs)
            b"/bin/bash".as_slice(),         // len 9  (mod 8 = 1 -> 7 pad NULs)
            b"/bin/sleep".as_slice(),        // len 10 (mod 8 = 2 -> 6 pad NULs)
            b"/usr/bin/env".as_slice(),      // len 12 (mod 8 = 4 -> 4 pad NULs)
            b"/usr/bin/cortex".as_slice(),   // len 15 (mod 8 = 7 -> 1 pad NUL)
        ] {
            let pad_nuls = align - (exec_path.len() % align);

            // 1. Leading empty argv[0]="" and argv[1]="" followed by real arg & envp.
            let mut buf = Vec::new();
            buf.extend_from_slice(&3i32.to_ne_bytes());
            buf.extend_from_slice(exec_path);
            buf.resize(buf.len() + pad_nuls, 0);
            buf.extend_from_slice(b"\0\0approve\0CORTEX_ORIGIN_TRACE_ID=subagent-empty0\0PATH=/bin\0");
            let env = parse_macos_procargs2_environ(&buf).expect("leading empty argv");
            assert!(
                env.iter()
                    .any(|(k, v)| k == "CORTEX_ORIGIN_TRACE_ID" && v == "subagent-empty0"),
                "empty leading argv must not eat envp for exec_path={:?}: {env:?}",
                String::from_utf8_lossy(exec_path)
            );

            // 2. All-empty argv (argc=3, argv=["", "", ""]) before envp.
            let mut buf_all_empty = Vec::new();
            buf_all_empty.extend_from_slice(&3i32.to_ne_bytes());
            buf_all_empty.extend_from_slice(exec_path);
            buf_all_empty.resize(buf_all_empty.len() + pad_nuls, 0);
            buf_all_empty.extend_from_slice(b"\0\0\0CORTEX_ORIGIN_TRACE_ID=subagent-all-empty\0");
            let env_all = parse_macos_procargs2_environ(&buf_all_empty).expect("all-empty argv");
            assert!(
                env_all
                    .iter()
                    .any(|(k, v)| k == "CORTEX_ORIGIN_TRACE_ID" && v == "subagent-all-empty"),
                "all-empty argv must not eat envp for exec_path={:?}: {env_all:?}",
                String::from_utf8_lossy(exec_path)
            );

            // 3. Middle empty argv slots (["cmd", "", "", "arg"]) + arg resembling KEY=VAL ignored.
            let mut buf_mid = Vec::new();
            buf_mid.extend_from_slice(&4i32.to_ne_bytes());
            buf_mid.extend_from_slice(exec_path);
            buf_mid.resize(buf_mid.len() + pad_nuls, 0);
            buf_mid.extend_from_slice(
                b"cmd\0\0\0ARG_ONLY=ignored\0CORTEX_ORIGIN_TRACE_ID=subagent-mid\0",
            );
            let env_mid = parse_macos_procargs2_environ(&buf_mid).expect("middle empty argv");
            assert!(
                !env_mid.iter().any(|(k, _)| k == "ARG_ONLY"),
                "argv slot must not leak into envp: {env_mid:?}"
            );
            assert!(
                env_mid
                    .iter()
                    .any(|(k, v)| k == "CORTEX_ORIGIN_TRACE_ID" && v == "subagent-mid"),
                "middle empty argv must preserve envp: {env_mid:?}"
            );
        }

        // 4. Synthetic unaligned buffer with empty argv slots.
        let mut unaligned = Vec::new();
        unaligned.extend_from_slice(&3i32.to_ne_bytes());
        unaligned.extend_from_slice(b"/bin/app\0\0\0arg2\0CORTEX_ORIGIN_TRACE_ID=trace-unaligned\0");
        let env_u = parse_macos_procargs2_environ(&unaligned).expect("unaligned empty argv");
        assert!(
            env_u
                .iter()
                .any(|(k, v)| k == "CORTEX_ORIGIN_TRACE_ID" && v == "trace-unaligned"),
            "synthetic unaligned empty argv must preserve envp: {env_u:?}"
        );
    }

    #[test]
    fn reads_self_and_pid1_proc_info() {
        let self_info = read_proc_info(std::process::id()).expect("self proc info");
        assert_eq!(self_info.pid, std::process::id());
        assert!(self_info.ppid > 0);
        assert_eq!(self_info.uid, current_euid());
        assert!(self_info.exe_path.is_some());
        assert!(self_info.start_time_token.is_some());

        let self_info_again = read_proc_info(std::process::id()).expect("self proc info repeat");
        assert_eq!(self_info.start_time_token, self_info_again.start_time_token);

        let pid1 = read_proc_info(1).expect("pid 1 info");
        assert_eq!(pid1.ppid, 0);
        assert_eq!(pid1.uid, 0);

        let missing = read_proc_info(i32::MAX as u32).expect_err("missing pid");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }
}
