//! Daemon Service Helper (`cortex service install|uninstall|status`).
//!
//! Renders and manages macOS `launchd` LaunchAgent (`com.cortex.serve.plist` with
//! `--launchd-socket Listeners`) or Linux `systemd --user` socket + service units
//! (`--systemd-notify`). Strictly TTY-only for mutating install/uninstall and blocks all
//! agent/subagent shells with `EXIT 78`.

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_home_dir_opt};
use crate::cli::{ServiceArgs, ServiceSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::io_safe::{ensure_real_dir, write_regular_nofollow};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

pub const MACOS_LAUNCHD_LABEL: &str = "com.cortex.serve";
pub const MACOS_LAUNCHD_SOCKET_KEY: &str = "Listeners";
pub const LINUX_SYSTEMD_SOCKET_NAME: &str = "cortex-serve.socket";
pub const LINUX_SYSTEMD_SERVICE_NAME: &str = "cortex-serve.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePlatform {
    MacOsLaunchd,
    LinuxSystemd,
}

impl ServicePlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOsLaunchd
        } else {
            Self::LinuxSystemd
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOsLaunchd => "macos_launchd",
            Self::LinuxSystemd => "linux_systemd",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedServiceUnit {
    pub path: PathBuf,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusReport {
    pub platform: ServicePlatform,
    pub installed: bool,
    pub daemon_listening: bool,
    pub socket_path: PathBuf,
    pub unit_paths: Vec<PathBuf>,
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render the canonical macOS `~/Library/LaunchAgents/com.cortex.serve.plist` LaunchAgent.
///
/// Runs `cortex serve --socket <socket_path>` directly as the user's UID (`RunAtLoad` +
/// `KeepAlive`, `Umask=0077`) rather than `<key>Sockets</key>` launchd-bound sockets: on macOS,
/// launchd-bound sockets inherit PID 1 (`UID 0`) kernel `LOCAL_PEERCRED`, which fail-closed UDS
/// clients reject (`UDS peer_cred UID 0 does not match EUID <user>`).
pub fn render_macos_launchd_plist(
    cortex_bin: &Path,
    cortex_home: &Path,
    socket_path: &Path,
) -> String {
    let bin_esc = xml_escape(&cortex_bin.to_string_lossy());
    let home_esc = xml_escape(&cortex_home.to_string_lossy());
    let sock_esc = xml_escape(&socket_path.to_string_lossy());
    let stdout_log = xml_escape(&cortex_home.join("run/serve.stdout.log").to_string_lossy());
    let stderr_log = xml_escape(&cortex_home.join("run/serve.stderr.log").to_string_lossy());

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin_esc}</string>
        <string>serve</string>
        <string>--socket</string>
        <string>{sock_esc}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>CORTEX_HOME</key>
        <string>{home_esc}</string>
        <key>CORTEX_SOCKET_PATH</key>
        <string>{sock_esc}</string>
    </dict>
    <key>Umask</key>
    <integer>63</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout_log}</string>
    <key>StandardErrorPath</key>
    <string>{stderr_log}</string>
</dict>
</plist>
"#
    )
}

/// Render the canonical Linux `systemd --user` socket (`cortex-serve.socket`) and service
/// (`cortex-serve.service` with `--systemd-notify`) units.
pub fn render_linux_systemd_units(
    cortex_bin: &Path,
    cortex_home: &Path,
    socket_path: &Path,
) -> (String, String) {
    let bin = cortex_bin.to_string_lossy();
    let home = cortex_home.to_string_lossy();
    let sock = socket_path.to_string_lossy();

    let socket_unit = format!(
        r#"[Unit]
Description=CORTEX-OS 0600 UDS Exocortex Daemon Socket

[Socket]
ListenStream={sock}
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"#
    );

    let service_unit = format!(
        r#"[Unit]
Description=CORTEX-OS Neuro-Symbolic Exocortex Daemon
Requires={LINUX_SYSTEMD_SOCKET_NAME}
After={LINUX_SYSTEMD_SOCKET_NAME}

[Service]
Type=notify
Environment="CORTEX_HOME={home}"
Environment="CORTEX_SOCKET_PATH={sock}"
ExecStart="{bin}" serve --systemd-notify
Restart=on-failure
RestartSec=2
UMask=0077

[Install]
WantedBy=default.target
"#
    );

    (socket_unit, service_unit)
}

/// Build the target unit list for `platform` rooted under `home_dir`.
pub fn build_service_units(
    platform: ServicePlatform,
    home_dir: &Path,
    cortex_bin: &Path,
    cortex_home: &Path,
    socket_path: &Path,
) -> Vec<RenderedServiceUnit> {
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let path = home_dir
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{MACOS_LAUNCHD_LABEL}.plist"));
            let content = render_macos_launchd_plist(cortex_bin, cortex_home, socket_path);
            vec![RenderedServiceUnit { path, content }]
        }
        ServicePlatform::LinuxSystemd => {
            let base = home_dir.join(".config").join("systemd").join("user");
            let (sock_content, svc_content) =
                render_linux_systemd_units(cortex_bin, cortex_home, socket_path);
            vec![
                RenderedServiceUnit {
                    path: base.join(LINUX_SYSTEMD_SOCKET_NAME),
                    content: sock_content,
                },
                RenderedServiceUnit {
                    path: base.join(LINUX_SYSTEMD_SERVICE_NAME),
                    content: svc_content,
                },
            ]
        }
    }
}

/// Read-only inspection of installed service unit files and live UDS socket reachability.
pub fn inspect_service_status(
    platform: ServicePlatform,
    home_dir: &Path,
    cortex_home: &Path,
    socket_path: &Path,
) -> ServiceStatusReport {
    let dummy_bin = Path::new("cortex");
    let units = build_service_units(platform, home_dir, dummy_bin, cortex_home, socket_path);
    let unit_paths: Vec<PathBuf> = units.into_iter().map(|u| u.path).collect();
    let installed = !unit_paths.is_empty()
        && unit_paths.iter().all(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        });
    let daemon_listening = fs::symlink_metadata(socket_path).is_ok()
        && UnixStream::connect(socket_path).is_ok();
    ServiceStatusReport {
        platform,
        installed,
        daemon_listening,
        socket_path: socket_path.to_path_buf(),
        unit_paths,
    }
}

fn resolve_service_bin(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => std::env::current_exe()
            .map(|p| fs::canonicalize(&p).unwrap_or(p))
            .map_err(|e| format!("failed resolving current `cortex` binary path: {e}")),
    }
}

pub fn run_service_cli(args: ServiceArgs) -> ExitCode {
    // 1. ALWAYS block agent/subagent ancestry (`EXIT 78`).
    if let Err(msg) = ensure_human_non_subagent_process("cortex service") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let platform = ServicePlatform::current();
    let Some(home_dir) = resolve_home_dir_opt() else {
        eprintln!("cortex service: HOME environment variable is unset");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    match args.action {
        ServiceSubcommand::Install {
            dry_run,
            cortex_home,
            socket,
            bin,
            json,
        } => {
            let cortex_home = cortex_home.unwrap_or_else(resolve_cortex_home_dir);
            let socket_path = socket.unwrap_or_else(|| cortex_home.join("run/daemon.sock"));
            let cortex_bin = match resolve_service_bin(bin) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("cortex service install error: {msg}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            let units = build_service_units(platform, &home_dir, &cortex_bin, &cortex_home, &socket_path);

            if dry_run {
                if json {
                    if let Ok(s) = serde_json::to_string_pretty(&serde_json::json!({
                        "action": "install",
                        "dry_run": true,
                        "platform": platform,
                        "units": units,
                    })) {
                        println!("{s}");
                    }
                } else {
                    for u in &units {
                        println!("# --- {} ---", u.path.display());
                        print!("{}", u.content);
                    }
                }
                return ExitCode::from(EXIT_OK);
            }

            // Mutating install requires real `/dev/tty` human approval (`EXIT 78`).
            if let Err(msg) = verify_human_tty_presence_for_db(
                "cortex service install",
                platform.as_str(),
                None,
                false,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }

            if let Err(e) = ensure_real_dir(&cortex_home.join("run")) {
                eprintln!("cortex service install failed creating run dir: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }

            for u in &units {
                if let Err(e) = write_regular_nofollow(&u.path, u.content.as_bytes()) {
                    eprintln!("cortex service install failed writing `{}`: {e}", u.path.display());
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }

            // Best-effort service activation using OS native manager.
            let activation_note = match platform {
                ServicePlatform::MacOsLaunchd => {
                    let uid = crate::ipc::current_euid();
                    let domain_service = format!("gui/{uid}/{MACOS_LAUNCHD_LABEL}");
                    let domain = format!("gui/{uid}");
                    let plist = units[0].path.display().to_string();
                    let _ = Command::new("launchctl")
                        .args(["bootout", &domain_service])
                        .output();
                    // `launchctl bootout` tears down asynchronously; wait briefly for the
                    // previous job to unload before calling `bootstrap` (avoids EIO / exit 5).
                    for _ in 0..10 {
                        let still_loaded = Command::new("launchctl")
                            .args(["print", &domain_service])
                            .output()
                            .is_ok_and(|o| o.status.success());
                        if !still_loaded {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    if fs::symlink_metadata(&socket_path)
                        .is_ok_and(|m| m.file_type().is_socket())
                    {
                        let _ = fs::remove_file(&socket_path);
                    }
                    let mut boot = Command::new("launchctl")
                        .args(["bootstrap", &domain, &plist])
                        .output();
                    if matches!(&boot, Ok(o) if !o.status.success()) {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        boot = Command::new("launchctl")
                            .args(["bootstrap", &domain, &plist])
                            .output();
                    }
                    match boot {
                        Ok(o) if o.status.success() => "launchd service bootstrapped".to_string(),
                        Ok(o) => format!(
                            "wrote plist; run `launchctl bootstrap {domain} {plist}` manually ({})",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ),
                        Err(e) => format!("wrote plist; launchctl invocation skipped ({e})"),
                    }
                }
                ServicePlatform::LinuxSystemd => {
                    let _ = Command::new("systemctl")
                        .args(["--user", "daemon-reload"])
                        .output();
                    match Command::new("systemctl")
                        .args(["--user", "enable", "--now", LINUX_SYSTEMD_SOCKET_NAME])
                        .output()
                    {
                        Ok(o) if o.status.success() => "systemd user socket enabled and started".to_string(),
                        Ok(o) => format!(
                            "wrote units; run `systemctl --user enable --now {LINUX_SYSTEMD_SOCKET_NAME}` manually ({})",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ),
                        Err(e) => format!("wrote units; systemctl invocation skipped ({e})"),
                    }
                }
            };

            if json {
                if let Ok(s) = serde_json::to_string_pretty(&serde_json::json!({
                    "action": "install",
                    "dry_run": false,
                    "platform": platform,
                    "units": units.iter().map(|u| &u.path).collect::<Vec<_>>(),
                    "activation": activation_note,
                })) {
                    println!("{s}");
                }
            } else {
                println!("cortex service install: OK ({activation_note})");
                for u in &units {
                    println!("  wrote {}", u.path.display());
                }
            }
            ExitCode::from(EXIT_OK)
        }
        ServiceSubcommand::Uninstall {
            dry_run,
            cortex_home,
            json,
        } => {
            let cortex_home = cortex_home.unwrap_or_else(resolve_cortex_home_dir);
            let socket_path = cortex_home.join("run/daemon.sock");
            let status = inspect_service_status(platform, &home_dir, &cortex_home, &socket_path);

            if dry_run {
                if json {
                    if let Ok(s) = serde_json::to_string_pretty(&serde_json::json!({
                        "action": "uninstall",
                        "dry_run": true,
                        "platform": platform,
                        "unit_paths": status.unit_paths,
                    })) {
                        println!("{s}");
                    }
                } else {
                    println!("cortex service uninstall --dry-run ({}):", platform.as_str());
                    for p in &status.unit_paths {
                        println!("  would remove {}", p.display());
                    }
                }
                return ExitCode::from(EXIT_OK);
            }

            if let Err(msg) = verify_human_tty_presence_for_db(
                "cortex service uninstall",
                platform.as_str(),
                None,
                false,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }

            match platform {
                ServicePlatform::MacOsLaunchd => {
                    let uid = crate::ipc::current_euid();
                    let _ = Command::new("launchctl")
                        .args(["bootout", &format!("gui/{uid}/{MACOS_LAUNCHD_LABEL}")])
                        .output();
                }
                ServicePlatform::LinuxSystemd => {
                    let _ = Command::new("systemctl")
                        .args([
                            "--user",
                            "disable",
                            "--now",
                            LINUX_SYSTEMD_SOCKET_NAME,
                            LINUX_SYSTEMD_SERVICE_NAME,
                        ])
                        .output();
                }
            }

            let mut removed = Vec::new();
            for p in &status.unit_paths {
                if let Ok(m) = fs::symlink_metadata(p) {
                    if m.file_type().is_symlink() || !m.is_file() {
                        eprintln!(
                            "POLICY_TAMPER_DETECTED: refusing to remove non-regular unit path `{}`",
                            p.display()
                        );
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                    if fs::remove_file(p).is_ok() {
                        removed.push(p.clone());
                    }
                }
            }
            if platform == ServicePlatform::LinuxSystemd {
                let _ = Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .output();
            }

            if json {
                if let Ok(s) = serde_json::to_string_pretty(&serde_json::json!({
                    "action": "uninstall",
                    "dry_run": false,
                    "platform": platform,
                    "removed": removed,
                })) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex service uninstall: OK (removed {} unit file(s))",
                    removed.len()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        ServiceSubcommand::Status {
            cortex_home,
            socket,
            json,
        } => {
            let cortex_home = cortex_home.unwrap_or_else(resolve_cortex_home_dir);
            let socket_path = socket.unwrap_or_else(|| cortex_home.join("run/daemon.sock"));
            let status = inspect_service_status(platform, &home_dir, &cortex_home, &socket_path);
            if json {
                if let Ok(s) = serde_json::to_string_pretty(&status) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex service status: platform={} installed={} daemon_listening={} socket={}",
                    status.platform.as_str(),
                    status.installed,
                    status.daemon_listening,
                    status.socket_path.display()
                );
                if !status.installed {
                    println!("  hint: run `cortex service install --dry-run` to preview service setup");
                }
            }
            ExitCode::from(EXIT_OK)
        }
    }
}
