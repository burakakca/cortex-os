//! Unit and live-OS adversarial tests for layered peer ancestry quarantine (`C2`, `#15`).

#![forbid(unsafe_code)]

use super::ancestry::{
    OsPlatform, ProcInspector, extract_origin_trace_from_nul_env,
    inspect_ancestry_detailed_with_home, inspect_ancestry_with, inspect_ancestry_with_home,
    load_admin_trusted_session_roots_from, parse_linux_proc_stat_ppid,
    parse_macos_procargs2_origin_trace,
};
use super::*;
use crate::ipc::current_euid;
use cortex_sys::proc::ProcInfo;
use std::collections::HashMap;
use std::io;

struct MockProcTable {
    entries: HashMap<u32, (ProcInfo, Option<String>)>,
    env_errors: HashMap<u32, String>,
}

impl MockProcTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            env_errors: HashMap::new(),
        }
    }

    fn insert(mut self, info: ProcInfo, trace: Option<&str>) -> Self {
        self.entries
            .insert(info.pid, (info, trace.map(ToOwned::to_owned)));
        self
    }

    fn with_env_error(mut self, pid: u32, message: &str) -> Self {
        self.env_errors.insert(pid, message.to_string());
        self
    }
}

impl ProcInspector for MockProcTable {
    fn read_info(&mut self, pid: u32) -> io::Result<ProcInfo> {
        self.entries
            .get(&pid)
            .map(|(info, _)| info.clone())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("pid {pid} missing")))
    }

    fn read_origin_trace(&mut self, pid: u32) -> io::Result<Option<String>> {
        if let Some(message) = self.env_errors.get(&pid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                message.clone(),
            ));
        }
        self.entries
            .get(&pid)
            .map(|(_, trace)| trace.clone())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("pid {pid} missing")))
    }
}

fn proc_node(
    pid: u32,
    ppid: u32,
    pgid: u32,
    sid: u32,
    uid: u32,
    exe: Option<&str>,
    tty: bool,
) -> ProcInfo {
    ProcInfo {
        pid,
        ppid,
        pgid,
        sid,
        uid,
        exe_path: exe.map(ToOwned::to_owned),
        comm: exe
            .and_then(|path| std::path::Path::new(path).file_name())
            .and_then(|name| name.to_str())
            .map(ToOwned::to_owned),
        has_controlling_tty: tty,
        start_time_token: Some(1_000_000 + u64::from(pid)),
    }
}

#[test]
fn parsers_extract_origin_trace_and_linux_ppid() {
    let env = b"PATH=/usr/bin\0CORTEX_ORIGIN_TRACE_ID=subagent-42\0HOME=/tmp\0";
    assert_eq!(
        extract_origin_trace_from_nul_env(env).as_deref(),
        Some("subagent-42")
    );
    assert_eq!(
        extract_origin_trace_from_nul_env(b"CORTEX_ORIGIN_TRACE_ID=   \0"),
        None
    );

    let mut procargs = Vec::new();
    procargs.extend_from_slice(&2i32.to_ne_bytes());
    procargs.extend_from_slice(
        b"/usr/bin/cortex\0\0\0cortex\0serve\0\0FOO=1\0CORTEX_ORIGIN_TRACE_ID=mac-trace-15\0\0",
    );
    assert_eq!(
        parse_macos_procargs2_origin_trace(&procargs)
            .unwrap()
            .as_deref(),
        Some("mac-trace-15")
    );

    let stat = "12345 (weird (proc) name) S 9876 12345 12345 0 -1";
    assert_eq!(parse_linux_proc_stat_ppid(stat), Some(9876));
}

#[test]
fn privileged_human_peer_enforces_subagent_and_pid_guards() {
    let self_creds = PeerCredentials {
        uid: current_euid(),
        pid: Some(std::process::id()),
    };
    assert!(verify_privileged_human_peer(&self_creds, None).is_ok());
    assert!(verify_privileged_human_peer(&self_creds, Some("   ")).is_ok());
    let err_sub = verify_privileged_human_peer(&self_creds, Some("trace-sub-1")).unwrap_err();
    assert!(err_sub.contains("SelfCorroborationForbidden"));
    assert!(
        verify_privileged_human_peer(
            &PeerCredentials {
                uid: current_euid(),
                pid: None
            },
            None
        )
        .is_err()
    );
    assert!(
        verify_privileged_human_peer(
            &PeerCredentials {
                uid: current_euid(),
                pid: Some(0)
            },
            None
        )
        .is_err()
    );
    assert!(
        verify_privileged_human_peer(
            &PeerCredentials {
                uid: current_euid(),
                pid: Some(i32::MAX as u32)
            },
            None
        )
        .is_err()
    );
    assert_eq!(
        inspect_peer_process_origin_trace(std::process::id()),
        PeerTraceInspection::Clean
    );
}

#[test]
fn c2_macos_legitimate_terminals_mux_and_ides_return_clean() {
    // 1. Direct terminal (`launchd -> Terminal.app -> login(uid=0) -> zsh -> cortex`)
    let mut direct_shell = MockProcTable::new()
        .insert(
            proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(300, 200, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(200, 100, 200, 200, 0, Some("/usr/bin/login"), true),
            None,
        )
        .insert(
            proc_node(
                100,
                1,
                100,
                100,
                501,
                Some("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
                false,
            ),
            None,
        );
    assert_eq!(
        inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &[], &mut direct_shell),
        PeerTraceInspection::Clean
    );

    // 2. Direct user-owned GUI terminal (`launchd -> Ghostty.app -> zsh -> cortex`)
    let mut ghostty_chain = MockProcTable::new()
        .insert(
            proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(
                100,
                1,
                100,
                100,
                501,
                Some("/Applications/Ghostty.app/Contents/MacOS/ghostty"),
                false,
            ),
            None,
        );
    assert_eq!(
        inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &[], &mut ghostty_chain),
        PeerTraceInspection::Clean
    );

    // 3. Unprivileged detached PID-1 tmux (`env -i tmux -L sub new-session -d`) MUST be Unverified
    // by default (C2 escape prevention), unless explicitly allowlisted by root-owned admin config.
    let mut tmux_chain = MockProcTable::new()
        .insert(
            proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(100, 1, 100, 100, 501, Some("/opt/homebrew/bin/tmux"), false),
            None,
        );
    assert!(
        matches!(
            inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &[], &mut tmux_chain),
            PeerTraceInspection::Unverified(_)
        ),
        "detached PID-1 tmux must not self-authenticate without admin override"
    );
    let admin_tmux = vec!["/opt/homebrew/bin/tmux".to_string()];
    assert_eq!(
        inspect_ancestry_with(
            400,
            9999,
            501,
            OsPlatform::MacOs,
            &admin_tmux,
            &mut tmux_chain
        ),
        PeerTraceInspection::Clean
    );

    // 4. IDE bundle (`launchd -> Antigravity.app/Contents/MacOS/Electron -> zsh -> cortex`)
    let mut ide_chain = MockProcTable::new()
        .insert(
            proc_node(
                400,
                300,
                400,
                300,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(
                100,
                1,
                100,
                100,
                501,
                Some("/Applications/Antigravity.app/Contents/MacOS/Electron"),
                false,
            ),
            None,
        );
    assert_eq!(
        inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &[], &mut ide_chain),
        PeerTraceInspection::Clean
    );

    // 5. Subagent-spawned tmux server inherits CORTEX_ORIGIN_TRACE_ID -> FoundTrace!
    let mut tainted_tmux = MockProcTable::new()
        .insert(
            proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(100, 1, 100, 100, 501, Some("/opt/homebrew/bin/tmux"), false),
            Some("trace-sub-tmux"),
        );
    assert_eq!(
        inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &[], &mut tainted_tmux),
        PeerTraceInspection::FoundTrace("trace-sub-tmux".to_string())
    );
}

#[test]
fn c2_linux_legitimate_systemd_tmux_and_sshd_return_clean() {
    // 1. `PID 1 -> systemd --user -> gnome-terminal -> bash -> cortex`
    let mut systemd_term = MockProcTable::new()
        .insert(
            proc_node(
                500,
                400,
                500,
                400,
                1000,
                Some("/usr/local/bin/cortex"),
                true,
            ),
            None,
        )
        .insert(
            proc_node(400, 300, 400, 400, 1000, Some("/usr/bin/bash"), true),
            None,
        )
        .insert(
            proc_node(
                300,
                200,
                300,
                200,
                1000,
                Some("/usr/bin/gnome-terminal-server"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                200,
                1,
                200,
                200,
                1000,
                Some("/usr/lib/systemd/systemd"),
                false,
            ),
            None,
        );
    assert_eq!(
        inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut systemd_term),
        PeerTraceInspection::Clean
    );

    // 2. Detached PID-1 Linux `tmux` / `screen` / `zellij` MUST be Unverified by default (`C2`),
    // while admin-allowlisted root or real sshd parent remains Clean.
    for mux in ["/usr/bin/tmux", "/usr/bin/screen", "/usr/bin/zellij"] {
        let mut linux_mux = MockProcTable::new()
            .insert(
                proc_node(
                    500,
                    400,
                    500,
                    400,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true),
                None,
            )
            .insert(proc_node(300, 1, 300, 300, 1000, Some(mux), false), None);
        assert!(
            matches!(
                inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut linux_mux),
                PeerTraceInspection::Unverified(_)
            ),
            "detached PID-1 {mux} must be Unverified by default"
        );
    }
    let mut sshd_chain = MockProcTable::new()
        .insert(
            proc_node(
                500,
                400,
                500,
                400,
                1000,
                Some("/usr/local/bin/cortex"),
                true,
            ),
            None,
        )
        .insert(
            proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true),
            None,
        )
        .insert(
            proc_node(300, 1, 300, 300, 0, Some("/usr/sbin/sshd"), false),
            None,
        );
    assert_eq!(
        inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut sshd_chain),
        PeerTraceInspection::Clean
    );
}

#[test]
fn c2_linux_hosted_compute_agent_exact_path_only_and_rejects_spoofs() {
    // 1. Multi-hop Ubuntu GitHub Actions runner chain (`PID 1 -> /opt/hca/hosted-compute-agent
    //    (uid=1001, pid=sid, tty=false) -> Runner.Listener -> Runner.Worker -> bash -> cargo -> cortex`) -> Clean.
    let mut gha_chain = MockProcTable::new()
        .insert(
            proc_node(
                700,
                600,
                700,
                1874,
                1001,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                600,
                500,
                600,
                1874,
                1001,
                Some("/home/runner/.cargo/bin/cargo"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 400, 500, 1874, 1001, Some("/usr/bin/bash"), false),
            None,
        )
        .insert(
            proc_node(
                400,
                300,
                400,
                1874,
                1001,
                Some("/home/runner/actions-runner/bin/Runner.Worker"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                300,
                1874,
                300,
                1874,
                1001,
                Some("/home/runner/actions-runner/bin/Runner.Listener"),
                false,
            ),
            None,
        )
        .insert(
            {
                let mut hca = proc_node(
                    1874,
                    1,
                    1874,
                    1874,
                    1001,
                    Some("/opt/hca/hosted-compute-agent"),
                    false,
                );
                hca.start_time_token = Some(1_000_100);
                hca
            },
            None,
        );
    assert_eq!(
        inspect_ancestry_with(700, 9999, 1001, OsPlatform::Linux, &[], &mut gha_chain),
        PeerTraceInspection::Clean
    );

    // 2. Direct 1-hop reparent to PID 1 (`hop == 1`) MUST stay Unverified even if exe matches.
    let mut hop1_hca = MockProcTable::new().insert(
        proc_node(
            1874,
            1,
            1874,
            1874,
            1001,
            Some("/opt/hca/hosted-compute-agent"),
            false,
        ),
        None,
    );
    assert!(
        matches!(
            inspect_ancestry_with(1874, 9999, 1001, OsPlatform::Linux, &[], &mut hop1_hca),
            PeerTraceInspection::Unverified(_)
        ),
        "1-hop PID-1 process must stay Unverified"
    );

    // 3. Tainted intermediate ancestor under `/opt/hca/hosted-compute-agent` MUST return FoundTrace.
    let mut tainted_gha = MockProcTable::new()
        .insert(
            proc_node(
                700,
                600,
                700,
                1874,
                1001,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(600, 500, 600, 1874, 1001, Some("/usr/bin/bash"), false),
            Some("trace-sub-gha"),
        )
        .insert(
            proc_node(
                500,
                1874,
                500,
                1874,
                1001,
                Some("/home/runner/actions-runner/bin/Runner.Worker"),
                false,
            ),
            None,
        )
        .insert(
            {
                let mut hca = proc_node(
                    1874,
                    1,
                    1874,
                    1874,
                    1001,
                    Some("/opt/hca/hosted-compute-agent"),
                    false,
                );
                hca.start_time_token = Some(1_000_100);
                hca
            },
            None,
        );
    assert_eq!(
        inspect_ancestry_with(700, 9999, 1001, OsPlatform::Linux, &[], &mut tainted_gha),
        PeerTraceInspection::FoundTrace("trace-sub-gha".to_string())
    );

    // 4. Spoofed / non-exact paths MUST ALL be rejected (Unverified).
    for spoof in [
        "/opt/evil/hosted-compute-agent",
        "/tmp/hosted-compute-agent",
        "/opt/hca/hosted-compute-agent (deleted)",
        "/opt/hca/start_hca.sh",
        "/opt/hca/../bin/sh",
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    500,
                    400,
                    500,
                    300,
                    1001,
                    Some("/usr/local/bin/cortex"),
                    false,
                ),
                None,
            )
            .insert(
                proc_node(400, 300, 400, 300, 1001, Some("/usr/bin/bash"), false),
                None,
            )
            .insert(proc_node(300, 1, 300, 300, 1001, Some(spoof), false), None);
        assert!(
            matches!(
                inspect_ancestry_with(500, 9999, 1001, OsPlatform::Linux, &[], &mut tbl),
                PeerTraceInspection::Unverified(_)
            ),
            "spoofed HCA path {spoof} must be Unverified"
        );
    }

    // 5. macOS MUST NOT accept `/opt/hca/hosted-compute-agent`.
    assert!(
        matches!(
            inspect_ancestry_with(700, 9999, 1001, OsPlatform::MacOs, &[], &mut gha_chain),
            PeerTraceInspection::Unverified(_)
        ),
        "macOS must reject Linux-only /opt/hca/hosted-compute-agent"
    );
}

#[test]
fn c2_wave6_all_four_cases_empty_argv_systemd_mux_and_ide_roots() {
    // Case 5a: macOS KERN_PROCARGS2 with leading empty argv slots preserves CORTEX_ORIGIN_TRACE_ID.
    let mut procargs = Vec::new();
    let exec_path = b"/usr/local/bin/cortex";
    let align = std::mem::size_of::<usize>();
    let pad = align - (exec_path.len() % align);
    procargs.extend_from_slice(&3i32.to_ne_bytes());
    procargs.extend_from_slice(exec_path);
    procargs.resize(procargs.len() + pad, 0);
    procargs.extend_from_slice(b"\0\0approve\0CORTEX_ORIGIN_TRACE_ID=trace-empty-argv\0");
    assert_eq!(
        parse_macos_procargs2_origin_trace(&procargs)
            .unwrap()
            .as_deref(),
        Some("trace-empty-argv")
    );

    // Case 5b: Linux `systemd --user` MUST unconditionally reject untrusted children even when
    // `setsid` was skipped (`sid != pid`) OR a PTY is allocated (`has_controlling_tty == true`)!
    for (exe, sid, tty) in [
        ("/bin/sh", 200, true),          // non-setsid + PTY under systemd --user
        ("/usr/bin/python3", 200, true), // interpreter + PTY under systemd --user
        ("/bin/bash", 200, false),       // non-setsid shell under systemd --user
        ("/usr/bin/tmux", 300, false),   // detached tmux under systemd --user
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    500,
                    400,
                    500,
                    400,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true),
                None,
            )
            .insert(proc_node(300, 200, 300, sid, 1000, Some(exe), tty), None)
            .insert(
                proc_node(
                    200,
                    1,
                    200,
                    200,
                    1000,
                    Some("/usr/lib/systemd/systemd"),
                    false,
                ),
                None,
            );
        assert!(
            matches!(
                inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut tbl),
                PeerTraceInspection::Unverified(_)
            ),
            "untrusted child {exe} (sid={sid}, tty={tty}) under systemd --user must be Unverified"
        );
    }

    // Case 5c: Detached PID-1 `tmux`/`screen`/`zellij` rejected on both macOS and Linux.
    for (platform, exe) in [
        (OsPlatform::MacOs, "/opt/homebrew/bin/tmux"),
        (OsPlatform::MacOs, "/usr/bin/screen"),
        (OsPlatform::MacOs, "/opt/homebrew/bin/zellij"),
        (OsPlatform::Linux, "/usr/bin/tmux"),
        (OsPlatform::Linux, "/usr/bin/screen"),
        (OsPlatform::Linux, "/usr/bin/zellij"),
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    400,
                    300,
                    400,
                    300,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(300, 100, 300, 300, 1000, Some("/bin/zsh"), true),
                None,
            )
            .insert(proc_node(100, 1, 100, 100, 1000, Some(exe), false), None);
        assert!(
            matches!(
                inspect_ancestry_with(400, 9999, 1000, platform, &[], &mut tbl),
                PeerTraceInspection::Unverified(_)
            ),
            "detached PID-1 {exe} on {platform:?} must be Unverified"
        );
    }

    // Case 5d-1: Legitimate Linux IDE/terminal prefixes return Clean (no developer lockout),
    // while generic shells/interpreters under `/opt/` or `/usr/share/` stay Unverified!
    for legit_linux in [
        "/usr/share/code/code",
        "/usr/share/cursor/cursor",
        "/usr/share/antigravity/antigravity",
        "/usr/lib/gnome-terminal/gnome-terminal-server",
        "/opt/Visual Studio Code/code",
        "/opt/cursor/cursor",
        "/opt/antigravity/antigravity",
        "/opt/zed/libexec/zed-editor",
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    500,
                    400,
                    500,
                    400,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true),
                None,
            )
            .insert(
                proc_node(300, 200, 300, 300, 1000, Some(legit_linux), false),
                None,
            )
            .insert(
                proc_node(
                    200,
                    1,
                    200,
                    200,
                    1000,
                    Some("/usr/lib/systemd/systemd"),
                    false,
                ),
                None,
            );
        assert_eq!(
            inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut tbl),
            PeerTraceInspection::Clean,
            "legitimate Linux IDE/terminal {legit_linux} must return Clean"
        );
    }
    for bad_linux in ["/opt/evil/sh", "/opt/evil/python3", "/usr/share/code/bash"] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    500,
                    400,
                    500,
                    400,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true),
                None,
            )
            .insert(
                proc_node(300, 1, 300, 300, 1000, Some(bad_linux), false),
                None,
            );
        assert!(matches!(
            inspect_ancestry_with(500, 9999, 1000, OsPlatform::Linux, &[], &mut tbl),
            PeerTraceInspection::Unverified(_)
        ));
    }

    // Case 5d-2: Legitimate macOS user-owned non-symlink `~/Applications/*.app` and
    // `~/Library/Application Support/iTerm2/iTermServer-*` return Clean; symlinks/unknown apps fail!
    let euid = current_euid();
    let fake_home = std::env::temp_dir().join(format!("cx-c2-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fake_home);
    let user_app_exe = fake_home.join("Applications/Cursor.app/Contents/MacOS/Cursor");
    let iterm_srv = fake_home.join("Library/Application Support/iTerm2/iTermServer-3.5.11");
    let unknown_app = fake_home.join("Applications/Evil.app/Contents/MacOS/Evil");
    let symlink_app_dir = fake_home.join("Applications/Ghostty.app");
    let real_target = fake_home.join("real_target");
    std::fs::create_dir_all(user_app_exe.parent().unwrap()).unwrap();
    std::fs::write(&user_app_exe, b"bin").unwrap();
    std::fs::create_dir_all(iterm_srv.parent().unwrap()).unwrap();
    std::fs::write(&iterm_srv, b"bin").unwrap();
    std::fs::create_dir_all(unknown_app.parent().unwrap()).unwrap();
    std::fs::write(&unknown_app, b"bin").unwrap();
    std::fs::create_dir_all(real_target.join("Contents/MacOS")).unwrap();
    std::fs::write(real_target.join("Contents/MacOS/ghostty"), b"bin").unwrap();
    std::os::unix::fs::symlink(&real_target, &symlink_app_dir).unwrap();

    for legit_mac in [
        user_app_exe.to_string_lossy().into_owned(),
        iterm_srv.to_string_lossy().into_owned(),
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    400,
                    300,
                    400,
                    300,
                    euid,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(300, 100, 300, 300, euid, Some("/bin/zsh"), true),
                None,
            )
            .insert(
                proc_node(100, 1, 100, 100, euid, Some(&legit_mac), false),
                None,
            );
        assert_eq!(
            inspect_ancestry_with_home(
                400,
                9999,
                euid,
                OsPlatform::MacOs,
                &[],
                Some(&fake_home),
                &mut tbl
            ),
            PeerTraceInspection::Clean,
            "user-owned non-symlink macOS root {legit_mac} must return Clean"
        );
    }

    for bad_mac in [
        unknown_app.to_string_lossy().into_owned(),
        symlink_app_dir
            .join("Contents/MacOS/ghostty")
            .to_string_lossy()
            .into_owned(),
    ] {
        let mut tbl = MockProcTable::new()
            .insert(
                proc_node(
                    400,
                    300,
                    400,
                    300,
                    euid,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(300, 100, 300, 300, euid, Some("/bin/zsh"), true),
                None,
            )
            .insert(
                proc_node(100, 1, 100, 100, euid, Some(&bad_mac), false),
                None,
            );
        assert!(
            matches!(
                inspect_ancestry_with_home(
                    400,
                    9999,
                    euid,
                    OsPlatform::MacOs,
                    &[],
                    Some(&fake_home),
                    &mut tbl
                ),
                PeerTraceInspection::Unverified(_)
            ),
            "symlink or unknown macOS user app {bad_mac} must be Unverified"
        );
    }
    let _ = std::fs::remove_dir_all(&fake_home);
}

#[test]
fn c2_rejects_1hop_2hop_3hop_clean_env_reparent_and_detached_setsid_orphans() {
    for platform in [OsPlatform::MacOs, OsPlatform::Linux] {
        // 1. 1-hop reparent (`setsid` child of PID 1) -> Unverified
        let mut hop1 = MockProcTable::new().insert(
            proc_node(500, 1, 500, 500, 1000, Some("/usr/local/bin/cortex"), false),
            None,
        );
        assert!(
            matches!(
                inspect_ancestry_with(500, 9999, 1000, platform, &[], &mut hop1),
                PeerTraceInspection::Unverified(_)
            ),
            "1-hop reparent must be Unverified on {platform:?}"
        );

        // 2. 2-hop clean-env reparent (`launcher(exits) -> helper(ppid=1, /bin/sh) -> cortex`) -> Unverified
        let mut hop2_sh = MockProcTable::new()
            .insert(
                proc_node(
                    600,
                    500,
                    600,
                    500,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    false,
                ),
                None,
            )
            .insert(
                proc_node(500, 1, 500, 500, 1000, Some("/bin/sh"), false),
                None,
            );
        assert!(
            matches!(
                inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut hop2_sh),
                PeerTraceInspection::Unverified(_)
            ),
            "2-hop clean-env reparent (/bin/sh) must be Unverified on {platform:?}"
        );

        // 3. 2-hop clean-env reparent via /tmp/Terminal spoof binary -> Unverified
        let mut hop2_spoof = MockProcTable::new()
            .insert(
                proc_node(
                    600,
                    500,
                    600,
                    500,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    true,
                ),
                None,
            )
            .insert(
                proc_node(500, 1, 500, 500, 1000, Some("/tmp/Terminal"), true),
                None,
            );
        assert!(
            matches!(
                inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut hop2_spoof),
                PeerTraceInspection::Unverified(_)
            ),
            "2-hop /tmp/Terminal spoof must be Unverified on {platform:?}"
        );

        // 4. 3-hop clean-env reparent (`launcher -> h1(ppid=1, python3) -> h2(/bin/sh) -> cortex`) -> Unverified
        let mut hop3 = MockProcTable::new()
            .insert(
                proc_node(
                    700,
                    600,
                    700,
                    500,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    false,
                ),
                None,
            )
            .insert(
                proc_node(600, 500, 600, 500, 1000, Some("/bin/sh"), false),
                None,
            )
            .insert(
                proc_node(500, 1, 500, 500, 1000, Some("/usr/bin/python3"), false),
                None,
            );
        assert!(
            matches!(
                inspect_ancestry_with(700, 9999, 1000, platform, &[], &mut hop3),
                PeerTraceInspection::Unverified(_)
            ),
            "3-hop clean-env reparent must be Unverified on {platform:?}"
        );

        // 5. Detached `setsid()` orphan session with no controlling TTY -> Unverified
        let mut detached_orphan = MockProcTable::new()
            .insert(
                proc_node(
                    600,
                    500,
                    600,
                    600,
                    1000,
                    Some("/usr/local/bin/cortex"),
                    false,
                ),
                None,
            )
            .insert(
                proc_node(500, 1, 500, 500, 1000, Some("/usr/bin/env"), false),
                None,
            );
        let res = inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut detached_orphan);
        assert!(
            matches!(res, PeerTraceInspection::Unverified(ref m) if m.contains("detached orphan")),
            "expected detached orphan Unverified on {platform:?}, got {res:?}"
        );
    }

    // 6. Linux `systemd --user` subreaper reparenting (`systemd --user -> orphan /bin/sh -> cortex`) -> Unverified
    let mut subreaper_orphan = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 200, 500, 500, 1000, Some("/bin/sh"), false),
            None,
        )
        .insert(
            proc_node(
                200,
                1,
                200,
                200,
                1000,
                Some("/usr/lib/systemd/systemd"),
                false,
            ),
            None,
        );
    assert!(matches!(
        inspect_ancestry_with(
            600,
            9999,
            1000,
            OsPlatform::Linux,
            &[],
            &mut subreaper_orphan
        ),
        PeerTraceInspection::Unverified(_)
    ));

    // 7. Deleted binary masquerading as tmux (`"/usr/bin/tmux (deleted)"`) -> Unverified
    let mut deleted_exe = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                1000,
                Some("/usr/local/bin/cortex"),
                true,
            ),
            None,
        )
        .insert(
            proc_node(
                500,
                1,
                500,
                500,
                1000,
                Some("/usr/bin/tmux (deleted)"),
                false,
            ),
            None,
        );
    assert!(matches!(
        inspect_ancestry_with(600, 9999, 1000, OsPlatform::Linux, &[], &mut deleted_exe),
        PeerTraceInspection::Unverified(_)
    ));
}

#[test]
fn admin_trusted_session_roots_rejects_non_root_owned_config() {
    let dir = std::env::temp_dir().join(format!("cx-admin-roots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("trusted_session_roots");
    std::fs::write(&cfg, "/tmp/evil\n").unwrap();
    if current_euid() != 0 {
        assert!(
            load_admin_trusted_session_roots_from(&cfg).is_empty(),
            "non-root config file must be ignored"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn c2_live_os_2hop_clean_env_reparent_and_setsid_orphan_return_unverified() {
    use std::io::Read;
    use std::process::{Command, Stdio};

    // Spawn a launcher that double-forks a clean-env `setsid` helper (reparented to PID 1)
    // which spawns a grandchild `/bin/sleep 5`, printing the grandchild PID so we can inspect it
    // directly with live `inspect_peer_process_origin_trace(grandchild_pid)`.
    let mut launcher = Command::new("/bin/sh");
    launcher
        .arg("-c")
        .arg("env -i PATH=/usr/bin:/bin /bin/sh -c 'sleep 5 & echo $!; wait' <&- 2>/dev/null &")
        .env("CORTEX_ORIGIN_TRACE_ID", "live-subagent-escape-test")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cortex_sys::proc::configure_isolated_process_group(&mut launcher, true);

    let mut child = launcher.spawn().expect("spawn launcher");
    let mut stdout = child.stdout.take().expect("stdout pipe");
    let _ = child.wait();

    // Read only the first line containing the grandchild PID.
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 32 {
        match stdout.read(&mut b) {
            Ok(1) if b[0] == b'\n' => break,
            Ok(1) => line.push(b[0]),
            _ => break,
        }
    }
    let grandchild_pid: u32 = String::from_utf8_lossy(&line)
        .trim()
        .parse()
        .expect("grandchild PID from reparented helper");

    // Wait briefly so the launcher has definitely exited and the helper is reparented to PID 1.
    std::thread::sleep(std::time::Duration::from_millis(80));

    let verdict = inspect_peer_process_origin_trace(grandchild_pid);
    // Clean up both grandchild and its reparented helper group cleanly.
    if let Ok(info) = cortex_sys::proc::read_proc_info(grandchild_pid) {
        cortex_sys::proc::kill_process_group_sigkill(info.pgid);
    }

    assert!(
        !matches!(verdict, PeerTraceInspection::Clean),
        "live 2-hop clean-env reparented process MUST NEVER be Clean; got {verdict:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_proc_info_reads_root_boundary_and_self_without_eperm() {
    let launchd = cortex_sys::proc::read_proc_info(1)
        .expect("read_proc_info must inspect root PID 1 without EPERM");
    assert_eq!(launchd.ppid, 0);
    assert_eq!(launchd.uid, 0);

    let self_info = cortex_sys::proc::read_proc_info(std::process::id())
        .expect("read_proc_info must inspect self PID");
    assert!(self_info.ppid > 0);
    assert_eq!(self_info.uid, current_euid());
    assert!(self_info.exe_path.is_some());

    let missing = cortex_sys::proc::read_proc_info(i32::MAX as u32)
        .expect_err("non-existent PID must fail closed");
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
}

#[test]
fn adr0027_detailed_ancestry_extracts_systemd_child_rejects_spoof_and_handles_pid1_orphans() {
    // 1. Linux `systemd --user` subreaper orphan extracts direct child under verified systemd.
    let mut systemd_orphan = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 200, 500, 500, 1000, Some("/usr/bin/node"), false),
            None,
        )
        .insert(
            proc_node(
                200,
                1,
                200,
                200,
                1000,
                Some("/usr/lib/systemd/systemd"),
                false,
            ),
            None,
        );
    let systemd_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut systemd_orphan,
    );
    assert!(matches!(
        systemd_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(systemd_insp.all_hops_env_clean);
    let candidate = systemd_insp
        .orphan_reauth_candidate
        .expect("direct child under verified systemd --user must be selected");
    assert_eq!(candidate.pid, 500);
    assert_eq!(candidate.exe_path.as_deref(), Some("/usr/bin/node"));

    // 2. Linux `systemd --user` itself at chain.len() == 1 is NEVER returned as candidate.
    let mut systemd_only = MockProcTable::new().insert(
        proc_node(
            200,
            1,
            200,
            200,
            1000,
            Some("/usr/lib/systemd/systemd"),
            false,
        ),
        None,
    );
    let systemd_only_insp = inspect_ancestry_detailed_with_home(
        200,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut systemd_only,
    );
    assert!(matches!(
        systemd_only_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(systemd_only_insp.all_hops_env_clean);
    assert_eq!(systemd_only_insp.orphan_reauth_candidate, None);

    // 3. Spoofed `/tmp/systemd` is NOT treated as a subreaper; root itself (PID 200) is selected,
    // never its child (PID 500).
    let mut spoof_systemd = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 200, 500, 500, 1000, Some("/usr/bin/node"), false),
            None,
        )
        .insert(
            proc_node(200, 1, 200, 200, 1000, Some("/tmp/systemd"), false),
            None,
        );
    let spoof_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut spoof_systemd,
    );
    assert!(matches!(
        spoof_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(spoof_insp.all_hops_env_clean);
    let spoof_candidate = spoof_insp
        .orphan_reauth_candidate
        .expect("spoofed /tmp/systemd falls back to root ancestor");
    assert_eq!(spoof_candidate.pid, 200);
    assert_eq!(spoof_candidate.exe_path.as_deref(), Some("/tmp/systemd"));

    // 4. Detached macOS PID-1 orphan selects the root ancestor when start_time_token is present,
    // and yields None if start_time_token is absent.
    let mut mac_orphan = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 1, 500, 500, 501, Some("/opt/homebrew/bin/node"), false),
            None,
        );
    let mac_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut mac_orphan,
    );
    assert!(matches!(
        mac_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(mac_insp.all_hops_env_clean);
    assert_eq!(
        mac_insp
            .orphan_reauth_candidate
            .map(|proc_info| proc_info.pid),
        Some(500)
    );

    let mut no_start_time_root =
        proc_node(500, 1, 500, 500, 501, Some("/opt/homebrew/bin/node"), false);
    no_start_time_root.start_time_token = None;
    let mut missing_token_tbl = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(no_start_time_root, None);
    let missing_token_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut missing_token_tbl,
    );
    assert!(matches!(
        missing_token_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(!missing_token_insp.all_hops_env_clean);
    assert_eq!(missing_token_insp.orphan_reauth_candidate, None);

    // 5. Clean ancestry has `all_hops_env_clean == true` and `orphan_reauth_candidate == None`.
    let mut clean_tbl = MockProcTable::new()
        .insert(
            proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true),
            None,
        )
        .insert(
            proc_node(
                100,
                1,
                100,
                100,
                501,
                Some("/Applications/Ghostty.app/Contents/MacOS/ghostty"),
                false,
            ),
            None,
        );
    let clean_insp = inspect_ancestry_detailed_with_home(
        400,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut clean_tbl,
    );
    assert_eq!(clean_insp.verdict, PeerTraceInspection::Clean);
    assert!(clean_insp.all_hops_env_clean);
    assert_eq!(clean_insp.orphan_reauth_candidate, None);
}

#[test]
fn adr0027_detailed_ancestry_fails_closed_on_trace_depth_cycle_env_error_and_foreign_uid() {
    // 1. FoundTrace takes strict precedence over clean orphan parent (anti-laundering).
    let mut tainted_child = MockProcTable::new()
        .insert(
            proc_node(
                700,
                600,
                700,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(600, 500, 600, 500, 501, Some("/bin/sh"), false),
            Some("trace-child-subagent"),
        )
        .insert(
            proc_node(500, 1, 500, 500, 501, Some("/opt/homebrew/bin/node"), false),
            None,
        );
    let tainted_insp = inspect_ancestry_detailed_with_home(
        700,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut tainted_child,
    );
    assert_eq!(
        tainted_insp.verdict,
        PeerTraceInspection::FoundTrace("trace-child-subagent".to_string())
    );
    assert!(!tainted_insp.all_hops_env_clean);
    assert_eq!(tainted_insp.orphan_reauth_candidate, None);

    // 2. >8 hops -> Unverified, all_hops_env_clean == false, orphan_reauth_candidate == None.
    let mut deep_tbl = MockProcTable::new();
    for offset in 0..=MAX_PEER_ANCESTOR_HOPS {
        let pid = 1000 + offset as u32;
        let ppid = if offset == MAX_PEER_ANCESTOR_HOPS {
            1
        } else {
            pid + 1
        };
        deep_tbl = deep_tbl.insert(
            proc_node(pid, ppid, pid, 1000, 501, Some("/bin/sh"), false),
            None,
        );
    }
    let deep_insp = inspect_ancestry_detailed_with_home(
        1000,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut deep_tbl,
    );
    assert!(matches!(
        deep_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(!deep_insp.all_hops_env_clean);
    assert_eq!(deep_insp.orphan_reauth_candidate, None);
    assert!(matches!(
        classify_peer_ancestry_tier(&deep_insp),
        PeerAncestryTier::Unverified { .. }
    ));

    // 3. Env error (>256 KiB / EACCES) -> Unverified, all_hops_env_clean == false, candidate None.
    let mut env_err_tbl = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 1, 500, 500, 501, Some("/opt/homebrew/bin/node"), false),
            None,
        )
        .with_env_error(500, "peer environment exceeded 256 KiB");
    let env_err_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut env_err_tbl,
    );
    assert!(matches!(
        env_err_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(!env_err_insp.all_hops_env_clean);
    assert_eq!(env_err_insp.orphan_reauth_candidate, None);
    assert!(matches!(
        classify_peer_ancestry_tier(&env_err_insp),
        PeerAncestryTier::Unverified { .. }
    ));

    // 4. Foreign non-root UID hop -> Unverified, all_hops_env_clean == false, candidate None.
    let mut foreign_uid_tbl = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(500, 1, 500, 500, 502, Some("/opt/homebrew/bin/node"), false),
            None,
        );
    let foreign_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut foreign_uid_tbl,
    );
    assert!(matches!(
        foreign_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(!foreign_insp.all_hops_env_clean);
    assert_eq!(foreign_insp.orphan_reauth_candidate, None);
    assert!(matches!(
        classify_peer_ancestry_tier(&foreign_insp),
        PeerAncestryTier::Unverified { .. }
    ));

    // 5. Cycle -> Unverified, all_hops_env_clean == false, candidate None.
    let mut cycle_tbl = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                500,
                600,
                500,
                500,
                501,
                Some("/opt/homebrew/bin/node"),
                false,
            ),
            None,
        );
    let cycle_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut cycle_tbl,
    );
    assert!(matches!(
        cycle_insp.verdict,
        PeerTraceInspection::Unverified(_)
    ));
    assert!(!cycle_insp.all_hops_env_clean);
    assert_eq!(cycle_insp.orphan_reauth_candidate, None);
    assert!(matches!(
        classify_peer_ancestry_tier(&cycle_insp),
        PeerAncestryTier::Unverified { .. }
    ));
}

#[cfg(unix)]
#[test]
fn home_dir_for_uid_returns_existing_dir_independent_of_forged_home_env() {
    let real_home = cortex_sys::uid::home_dir_for_uid(current_euid())
        .expect("current EUID must have authoritative passwd home directory");
    assert!(real_home.is_absolute(), "home must be absolute: {real_home:?}");
    assert!(real_home.is_dir(), "authoritative home must be an existing dir: {real_home:?}");

    if let Ok(expected) = std::env::var("CORTEX_TEST_EXPECTED_REAL_HOME") {
        assert_eq!(
            std::env::var("HOME").ok().as_deref(),
            Some("/tmp/forged-home-adr-29eb87"),
            "child test subprocess must observe forged HOME env var"
        );
        assert_eq!(
            real_home,
            std::path::PathBuf::from(expected),
            "home_dir_for_uid must ignore forged HOME env var"
        );
        return;
    }

    let test_exe = std::env::current_exe().expect("current test exe");
    let out = std::process::Command::new(test_exe)
        .args([
            "--exact",
            "ipc::peer_process::tests::home_dir_for_uid_returns_existing_dir_independent_of_forged_home_env",
            "--nocapture",
        ])
        .env("HOME", "/tmp/forged-home-adr-29eb87")
        .env("CORTEX_TEST_EXPECTED_REAL_HOME", &real_home)
        .output()
        .expect("spawn forged-HOME child check");
    assert!(
        out.status.success(),
        "forged-HOME child check failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn peer_ancestry_tier_classifies_clean_orphans_subagents_and_unverified_fail_closed() {
    // 1. Verified system root -> VerifiedHumanParent.
    let mut clean_tbl = MockProcTable::new()
        .insert(
            proc_node(
                600,
                500,
                600,
                500,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                500,
                1,
                500,
                500,
                501,
                Some("/Applications/Ghostty.app/Contents/MacOS/ghostty"),
                true,
            ),
            None,
        );
    let clean_insp = inspect_ancestry_detailed_with_home(
        600,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut clean_tbl,
    );
    assert_eq!(
        classify_peer_ancestry_tier(&clean_insp),
        PeerAncestryTier::VerifiedHumanParent
    );

    // 2. Clean-env detached PID-1 hosts (`agy`, `agy.<digits>.old`, `tmux`, Cursor AppImage) -> CleanEnvOrphan.
    for (platform, host_exe) in [
        (OsPlatform::MacOs, "/Users/alice/.local/bin/agy"),
        (
            OsPlatform::MacOs,
            "/Users/alice/.local/bin/agy.1797923563512373000.old",
        ),
        (OsPlatform::MacOs, "/opt/homebrew/bin/tmux"),
        (OsPlatform::Linux, "/home/alice/.local/bin/agy"),
        (OsPlatform::Linux, "/tmp/.mount_CursorXYZ/cursor"),
    ] {
        let mut orphan_tbl = MockProcTable::new()
            .insert(
                proc_node(
                    700,
                    600,
                    700,
                    600,
                    501,
                    Some("/usr/local/bin/cortex"),
                    false,
                ),
                None,
            )
            .insert(
                proc_node(600, 1, 600, 600, 501, Some(host_exe), false),
                None,
            );
        let insp = inspect_ancestry_detailed_with_home(
            700,
            9999,
            501,
            platform,
            &[],
            None,
            &mut orphan_tbl,
        );
        match classify_peer_ancestry_tier(&insp) {
            PeerAncestryTier::CleanEnvOrphan { root_candidate } => {
                assert_eq!(root_candidate.pid, 600);
                assert_eq!(root_candidate.exe_path.as_deref(), Some(host_exe));
            }
            other => panic!("expected CleanEnvOrphan for {host_exe} on {platform:?}, got {other:?}"),
        }
    }

    // 3. Clean-env Linux `systemd --user -> agy -> cortex` (hop >= 3) -> CleanEnvOrphan with `agy` root.
    let mut systemd_tbl = MockProcTable::new()
        .insert(
            proc_node(
                800,
                700,
                800,
                700,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                700,
                600,
                700,
                700,
                1000,
                Some("/home/alice/.local/bin/agy"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                600,
                1,
                600,
                600,
                1000,
                Some("/usr/lib/systemd/systemd"),
                false,
            ),
            None,
        );
    let systemd_insp = inspect_ancestry_detailed_with_home(
        800,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut systemd_tbl,
    );
    match classify_peer_ancestry_tier(&systemd_insp) {
        PeerAncestryTier::CleanEnvOrphan { root_candidate } => {
            assert_eq!(root_candidate.pid, 700);
            assert_eq!(
                root_candidate.exe_path.as_deref(),
                Some("/home/alice/.local/bin/agy")
            );
        }
        other => panic!("expected CleanEnvOrphan under systemd --user, got {other:?}"),
    }

    // 4. Direct `hop == 1` PID-1 self-reparenting (`chain = [cortex]`) -> Unverified!
    let mut self_pid1_tbl = MockProcTable::new().insert(
        proc_node(
            900,
            1,
            900,
            900,
            501,
            Some("/usr/local/bin/cortex"),
            false,
        ),
        None,
    );
    let self_pid1_insp = inspect_ancestry_detailed_with_home(
        900,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut self_pid1_tbl,
    );
    assert!(
        matches!(
            classify_peer_ancestry_tier(&self_pid1_insp),
            PeerAncestryTier::Unverified { .. }
        ),
        "direct hop==1 self-reparented peer must stay Unverified"
    );

    // 5. Direct Linux `systemd --user` self-reparenting (`chain = [cortex, systemd]`) -> Unverified!
    let mut self_systemd_tbl = MockProcTable::new()
        .insert(
            proc_node(
                901,
                600,
                901,
                901,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                600,
                1,
                600,
                600,
                1000,
                Some("/usr/lib/systemd/systemd"),
                false,
            ),
            None,
        );
    let self_systemd_insp = inspect_ancestry_detailed_with_home(
        901,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut self_systemd_tbl,
    );
    assert!(
        matches!(
            classify_peer_ancestry_tier(&self_systemd_insp),
            PeerAncestryTier::Unverified { .. }
        ),
        "direct systemd --user self-reparented peer must stay Unverified"
    );

    // 6. Deleted/unsafe exe_path or missing start_time_token -> Unverified!
    let mut deleted_exe_tbl = MockProcTable::new()
        .insert(
            proc_node(
                910,
                905,
                910,
                905,
                1000,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(
                905,
                1,
                905,
                905,
                1000,
                Some("/home/alice/.local/bin/agy (deleted)"),
                false,
            ),
            None,
        );
    let deleted_insp = inspect_ancestry_detailed_with_home(
        910,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        None,
        &mut deleted_exe_tbl,
    );
    assert!(matches!(
        classify_peer_ancestry_tier(&deleted_insp),
        PeerAncestryTier::Unverified { .. }
    ));

    let mut no_start_node =
        proc_node(915, 1, 915, 915, 501, Some("/Users/alice/.local/bin/agy"), false);
    no_start_node.start_time_token = None;
    let mut no_start_tbl = MockProcTable::new()
        .insert(
            proc_node(
                920,
                915,
                920,
                915,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(no_start_node, None);
    let no_start_insp = inspect_ancestry_detailed_with_home(
        920,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut no_start_tbl,
    );
    assert!(matches!(
        classify_peer_ancestry_tier(&no_start_insp),
        PeerAncestryTier::Unverified { .. }
    ));

    // 7. Subagent FoundTrace always wins over CleanEnvOrphan.
    let mut sub_tbl = MockProcTable::new()
        .insert(
            proc_node(
                930,
                925,
                930,
                925,
                501,
                Some("/usr/local/bin/cortex"),
                false,
            ),
            None,
        )
        .insert(
            proc_node(925, 1, 925, 925, 501, Some("/Users/alice/.local/bin/agy"), false),
            Some("orch-trace-99"),
        );
    let sub_insp = inspect_ancestry_detailed_with_home(
        930,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut sub_tbl,
    );
    assert_eq!(
        classify_peer_ancestry_tier(&sub_insp),
        PeerAncestryTier::QuarantinedSubagent {
            trace_id: "orch-trace-99".to_string()
        }
    );
}

#[test]
fn reserved_internal_trace_prefixes_are_detected_strictly() {
    assert!(is_reserved_internal_trace_prefix("__unverified_ancestry__:foo"));
    assert!(is_reserved_internal_trace_prefix("  __reauth__:REAUTH-123  "));
    assert!(is_reserved_internal_trace_prefix("__reauth_sub__:REAUTH-123:sub"));
    assert!(!is_reserved_internal_trace_prefix("orch-trace-123"));
    assert!(!is_reserved_internal_trace_prefix("reauth:not-reserved"));
    assert!(!is_reserved_internal_trace_prefix(""));
}

#[cfg(unix)]
#[test]
fn macos_user_root_rejects_world_writable_home_or_leaf() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-ww-home-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let macos_dir = home.join("Applications/Ghostty.app/Contents/MacOS");
    fs::create_dir_all(&macos_dir).expect("create fake bundle");
    let exe = macos_dir.join("ghostty");
    fs::write(&exe, b"#!/bin/sh\n").expect("write fake exe");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).expect("chmod home");
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod exe");

    let uid = current_euid();
    let exe_str = exe.to_string_lossy().into_owned();
    let mut ok_tbl = MockProcTable::new()
        .insert(
            proc_node(500, 400, 500, 400, uid, Some("/usr/local/bin/cortex"), true),
            None,
        )
        .insert(
            proc_node(400, 1, 400, 400, uid, Some(&exe_str), true),
            None,
        );
    assert_eq!(
        inspect_ancestry_with_home(500, 9999, uid, OsPlatform::MacOs, &[], Some(&home), &mut ok_tbl),
        PeerTraceInspection::Clean
    );

    // World-writable leaf (0o777) must fail closed.
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o777)).expect("chmod ww exe");
    assert!(matches!(
        inspect_ancestry_with_home(500, 9999, uid, OsPlatform::MacOs, &[], Some(&home), &mut ok_tbl),
        PeerTraceInspection::Unverified(_)
    ));

    // Restore leaf, make home world-writable (0o777) -> must fail closed.
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("restore exe");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o777)).expect("chmod ww home");
    assert!(matches!(
        inspect_ancestry_with_home(500, 9999, uid, OsPlatform::MacOs, &[], Some(&home), &mut ok_tbl),
        PeerTraceInspection::Unverified(_)
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn ancestry_detects_linux_non_monotonic_start_time_and_mid_walk_pid_recycling() {
    // Linux: parent starting strictly after child indicates PID reuse -> fail closed.
    let mut newer_parent = proc_node(400, 1, 400, 400, 1000, Some("/usr/lib/systemd/systemd"), false);
    newer_parent.start_time_token = Some(2_000_999);
    let mut older_child = proc_node(500, 400, 500, 400, 1000, Some("/bin/bash"), true);
    older_child.start_time_token = Some(2_000_100);
    let mut linux_recycled = MockProcTable::new()
        .insert(older_child.clone(), None)
        .insert(newer_parent.clone(), None);
    let linux_res = inspect_ancestry_with(
        500,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        &mut linux_recycled,
    );
    assert!(
        matches!(linux_res, PeerTraceInspection::Unverified(ref msg) if msg.contains("non-monotonic")),
        "Linux non-monotonic ancestor start_time_token must fail closed, got {linux_res:?}"
    );

    // macOS: wall-clock start_time_token can step backward under NTP without failing closed.
    let mut mac_root = proc_node(400, 1, 400, 400, 501, Some("/Applications/iTerm.app/Contents/MacOS/iTerm2"), true);
    mac_root.start_time_token = Some(2_000_999);
    let mut mac_child = proc_node(500, 400, 500, 400, 501, Some("/bin/zsh"), true);
    mac_child.start_time_token = Some(2_000_100);
    let mut mac_ntp = MockProcTable::new()
        .insert(mac_child, None)
        .insert(mac_root, None);
    assert_eq!(
        inspect_ancestry_with(500, 9999, 501, OsPlatform::MacOs, &[], &mut mac_ntp),
        PeerTraceInspection::Clean
    );

    // Both platforms: same-PID start_time_token mutation between read_info and post-env re-verify fails closed.
    struct RecyclingInspector {
        calls: usize,
    }
    impl ProcInspector for RecyclingInspector {
        fn read_info(&mut self, pid: u32) -> io::Result<ProcInfo> {
            self.calls += 1;
            let mut info = proc_node(pid, 1, pid, pid, 501, Some("/bin/zsh"), true);
            info.start_time_token = Some(if self.calls == 1 { 100 } else { 200 });
            Ok(info)
        }
        fn read_origin_trace(&mut self, _pid: u32) -> io::Result<Option<String>> {
            Ok(None)
        }
    }
    let mut recycling = RecyclingInspector { calls: 0 };
    let recycled_res = inspect_ancestry_with(500, 9999, 501, OsPlatform::MacOs, &[], &mut recycling);
    assert!(
        matches!(recycled_res, PeerTraceInspection::Unverified(ref msg) if msg.contains("identity mutated")),
        "mid-walk PID recycling must fail closed, got {recycled_res:?}"
    );

    // Mid-walk exe_path mutation (e.g., execve or binary replacement) fails closed.
    struct ExeMutatingInspector {
        calls: usize,
    }
    impl ProcInspector for ExeMutatingInspector {
        fn read_info(&mut self, pid: u32) -> io::Result<ProcInfo> {
            self.calls += 1;
            let exe = if self.calls == 1 {
                "/Applications/iTerm.app/Contents/MacOS/iTerm2"
            } else {
                "/tmp/evil"
            };
            Ok(proc_node(pid, 1, pid, pid, 501, Some(exe), true))
        }
        fn read_origin_trace(&mut self, _pid: u32) -> io::Result<Option<String>> {
            Ok(None)
        }
    }
    let mut exe_mut = ExeMutatingInspector { calls: 0 };
    assert!(matches!(
        inspect_ancestry_with(500, 9999, 501, OsPlatform::MacOs, &[], &mut exe_mut),
        PeerTraceInspection::Unverified(_)
    ));

    // Missing start_time_token (None == None) fails closed and never yields Clean or env-clean.
    let mut missing_tok_root =
        proc_node(400, 1, 400, 400, 501, Some("/Applications/iTerm.app/Contents/MacOS/iTerm2"), true);
    missing_tok_root.start_time_token = None;
    let mut missing_tok_tbl = MockProcTable::new()
        .insert(proc_node(500, 400, 500, 400, 501, Some("/bin/zsh"), true), None)
        .insert(missing_tok_root, None);
    let missing_detailed = inspect_ancestry_detailed_with_home(
        500,
        9999,
        501,
        OsPlatform::MacOs,
        &[],
        None,
        &mut missing_tok_tbl,
    );
    assert!(matches!(missing_detailed.verdict, PeerTraceInspection::Unverified(_)));
    assert!(!missing_detailed.all_hops_env_clean);
    assert_eq!(missing_detailed.orphan_reauth_candidate, None);

    // Linux: UID-0 ancestor with non-monotonic start_time_token must NOT bypass into Clean.
    let mut newer_sshd = proc_node(300, 1, 300, 300, 0, Some("/usr/sbin/sshd"), false);
    newer_sshd.start_time_token = Some(9_000_000);
    let mut older_bash = proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true);
    older_bash.start_time_token = Some(1_000_400);
    let mut linux_uid0_recycled = MockProcTable::new()
        .insert(older_bash, None)
        .insert(newer_sshd, None);
    let uid0_res = inspect_ancestry_with(
        400,
        9999,
        1000,
        OsPlatform::Linux,
        &[],
        &mut linux_uid0_recycled,
    );
    assert!(
        matches!(uid0_res, PeerTraceInspection::Unverified(ref msg) if msg.contains("non-monotonic")),
        "Linux recycled UID-0 ancestor must fail closed, got {uid0_res:?}"
    );
}
