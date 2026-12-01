//! Unit and live-OS adversarial tests for layered peer ancestry quarantine (`C2`, `#15`).

#![forbid(unsafe_code)]

use super::ancestry::{
    extract_origin_trace_from_nul_env, inspect_ancestry_with, inspect_ancestry_with_home,
    load_admin_trusted_session_roots_from, parse_linux_proc_stat_ppid,
    parse_macos_procargs2_origin_trace, OsPlatform, ProcInspector,
};
use super::*;
use crate::ipc::current_euid;
use cortex_sys::proc::ProcInfo;
use std::collections::HashMap;
use std::io;

struct MockProcTable {
    entries: HashMap<u32, (ProcInfo, Option<String>)>,
}

impl MockProcTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn insert(mut self, info: ProcInfo, trace: Option<&str>) -> Self {
        self.entries
            .insert(info.pid, (info, trace.map(ToOwned::to_owned)));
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
            .and_then(|p| std::path::Path::new(p).file_name())
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned),
        has_controlling_tty: tty,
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
        .insert(proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(300, 200, 300, 300, 501, Some("/bin/zsh"), true), None)
        .insert(proc_node(200, 100, 200, 200, 0, Some("/usr/bin/login"), true), None)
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
        .insert(proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true), None)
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
        .insert(proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true), None)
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
        inspect_ancestry_with(400, 9999, 501, OsPlatform::MacOs, &admin_tmux, &mut tmux_chain),
        PeerTraceInspection::Clean
    );

    // 4. IDE bundle (`launchd -> Antigravity.app/Contents/MacOS/Electron -> zsh -> cortex`)
    let mut ide_chain = MockProcTable::new()
        .insert(proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), false), None)
        .insert(proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true), None)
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
        .insert(proc_node(400, 300, 400, 300, 501, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(300, 100, 300, 300, 501, Some("/bin/zsh"), true), None)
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
        .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(400, 300, 400, 400, 1000, Some("/usr/bin/bash"), true), None)
        .insert(
            proc_node(300, 200, 300, 200, 1000, Some("/usr/bin/gnome-terminal-server"), false),
            None,
        )
        .insert(
            proc_node(200, 1, 200, 200, 1000, Some("/usr/lib/systemd/systemd"), false),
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
            .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true), None)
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
        .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
        .insert(proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true), None)
        .insert(proc_node(300, 1, 300, 300, 0, Some("/usr/sbin/sshd"), false), None);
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
        .insert(proc_node(700, 600, 700, 1874, 1001, Some("/usr/local/bin/cortex"), false), None)
        .insert(proc_node(600, 500, 600, 1874, 1001, Some("/home/runner/.cargo/bin/cargo"), false), None)
        .insert(proc_node(500, 400, 500, 1874, 1001, Some("/usr/bin/bash"), false), None)
        .insert(proc_node(400, 300, 400, 1874, 1001, Some("/home/runner/actions-runner/bin/Runner.Worker"), false), None)
        .insert(proc_node(300, 1874, 300, 1874, 1001, Some("/home/runner/actions-runner/bin/Runner.Listener"), false), None)
        .insert(proc_node(1874, 1, 1874, 1874, 1001, Some("/opt/hca/hosted-compute-agent"), false), None);
    assert_eq!(
        inspect_ancestry_with(700, 9999, 1001, OsPlatform::Linux, &[], &mut gha_chain),
        PeerTraceInspection::Clean
    );

    // 2. Direct 1-hop reparent to PID 1 (`hop == 1`) MUST stay Unverified even if exe matches.
    let mut hop1_hca = MockProcTable::new().insert(
        proc_node(1874, 1, 1874, 1874, 1001, Some("/opt/hca/hosted-compute-agent"), false),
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
        .insert(proc_node(700, 600, 700, 1874, 1001, Some("/usr/local/bin/cortex"), false), None)
        .insert(proc_node(600, 500, 600, 1874, 1001, Some("/usr/bin/bash"), false), Some("trace-sub-gha"))
        .insert(proc_node(500, 1874, 500, 1874, 1001, Some("/home/runner/actions-runner/bin/Runner.Worker"), false), None)
        .insert(proc_node(1874, 1, 1874, 1874, 1001, Some("/opt/hca/hosted-compute-agent"), false), None);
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
            .insert(proc_node(500, 400, 500, 300, 1001, Some("/usr/local/bin/cortex"), false), None)
            .insert(proc_node(400, 300, 400, 300, 1001, Some("/usr/bin/bash"), false), None)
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
        parse_macos_procargs2_origin_trace(&procargs).unwrap().as_deref(),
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
            .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true), None)
            .insert(proc_node(300, 200, 300, sid, 1000, Some(exe), tty), None)
            .insert(
                proc_node(200, 1, 200, 200, 1000, Some("/usr/lib/systemd/systemd"), false),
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
            .insert(proc_node(400, 300, 400, 300, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(300, 100, 300, 300, 1000, Some("/bin/zsh"), true), None)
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
            .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true), None)
            .insert(proc_node(300, 200, 300, 300, 1000, Some(legit_linux), false), None)
            .insert(
                proc_node(200, 1, 200, 200, 1000, Some("/usr/lib/systemd/systemd"), false),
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
            .insert(proc_node(500, 400, 500, 400, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(400, 300, 400, 400, 1000, Some("/bin/bash"), true), None)
            .insert(proc_node(300, 1, 300, 300, 1000, Some(bad_linux), false), None);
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
            .insert(proc_node(400, 300, 400, 300, euid, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(300, 100, 300, 300, euid, Some("/bin/zsh"), true), None)
            .insert(proc_node(100, 1, 100, 100, euid, Some(&legit_mac), false), None);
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
            .insert(proc_node(400, 300, 400, 300, euid, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(300, 100, 300, 300, euid, Some("/bin/zsh"), true), None)
            .insert(proc_node(100, 1, 100, 100, euid, Some(&bad_mac), false), None);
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
            .insert(proc_node(600, 500, 600, 500, 1000, Some("/usr/local/bin/cortex"), false), None)
            .insert(proc_node(500, 1, 500, 500, 1000, Some("/bin/sh"), false), None);
        assert!(
            matches!(
                inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut hop2_sh),
                PeerTraceInspection::Unverified(_)
            ),
            "2-hop clean-env reparent (/bin/sh) must be Unverified on {platform:?}"
        );

        // 3. 2-hop clean-env reparent via /tmp/Terminal spoof binary -> Unverified
        let mut hop2_spoof = MockProcTable::new()
            .insert(proc_node(600, 500, 600, 500, 1000, Some("/usr/local/bin/cortex"), true), None)
            .insert(proc_node(500, 1, 500, 500, 1000, Some("/tmp/Terminal"), true), None);
        assert!(
            matches!(
                inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut hop2_spoof),
                PeerTraceInspection::Unverified(_)
            ),
            "2-hop /tmp/Terminal spoof must be Unverified on {platform:?}"
        );

        // 4. 3-hop clean-env reparent (`launcher -> h1(ppid=1, python3) -> h2(/bin/sh) -> cortex`) -> Unverified
        let mut hop3 = MockProcTable::new()
            .insert(proc_node(700, 600, 700, 500, 1000, Some("/usr/local/bin/cortex"), false), None)
            .insert(proc_node(600, 500, 600, 500, 1000, Some("/bin/sh"), false), None)
            .insert(proc_node(500, 1, 500, 500, 1000, Some("/usr/bin/python3"), false), None);
        assert!(
            matches!(
                inspect_ancestry_with(700, 9999, 1000, platform, &[], &mut hop3),
                PeerTraceInspection::Unverified(_)
            ),
            "3-hop clean-env reparent must be Unverified on {platform:?}"
        );

        // 5. Detached `setsid()` orphan session with no controlling TTY -> Unverified
        let mut detached_orphan = MockProcTable::new()
            .insert(proc_node(600, 500, 600, 600, 1000, Some("/usr/local/bin/cortex"), false), None)
            .insert(proc_node(500, 1, 500, 500, 1000, Some("/usr/bin/env"), false), None);
        let res = inspect_ancestry_with(600, 9999, 1000, platform, &[], &mut detached_orphan);
        assert!(
            matches!(res, PeerTraceInspection::Unverified(ref m) if m.contains("detached orphan")),
            "expected detached orphan Unverified on {platform:?}, got {res:?}"
        );
    }

    // 6. Linux `systemd --user` subreaper reparenting (`systemd --user -> orphan /bin/sh -> cortex`) -> Unverified
    let mut subreaper_orphan = MockProcTable::new()
        .insert(proc_node(600, 500, 600, 500, 1000, Some("/usr/local/bin/cortex"), false), None)
        .insert(proc_node(500, 200, 500, 500, 1000, Some("/bin/sh"), false), None)
        .insert(proc_node(200, 1, 200, 200, 1000, Some("/usr/lib/systemd/systemd"), false), None);
    assert!(matches!(
        inspect_ancestry_with(600, 9999, 1000, OsPlatform::Linux, &[], &mut subreaper_orphan),
        PeerTraceInspection::Unverified(_)
    ));

    // 7. Deleted binary masquerading as tmux (`"/usr/bin/tmux (deleted)"`) -> Unverified
    let mut deleted_exe = MockProcTable::new()
        .insert(proc_node(600, 500, 600, 500, 1000, Some("/usr/local/bin/cortex"), true), None)
        .insert(
            proc_node(500, 1, 500, 500, 1000, Some("/usr/bin/tmux (deleted)"), false),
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
        .arg(
            "env -i PATH=/usr/bin:/bin /bin/sh -c 'sleep 5 & echo $!; wait' <&- 2>/dev/null &",
        )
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
