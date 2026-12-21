//! Daemon Service Helper (`cortex service install|uninstall|status|start|stop|restart`).
//!
//! Renders and manages macOS `launchd` LaunchAgent (`com.cortex.serve.plist`) or Linux
//! `systemd --user` socket + service units (`--systemd-notify`). Strictly TTY-only for mutating
//! install/uninstall/start/stop/restart and blocks all agent/subagent shells with `EXIT 78`.

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_home_dir_opt};
use super::service_lifecycle::{
    is_socket_listening, restart_installed_service_verified, start_installed_service_verified,
    stop_installed_service_verified, verify_service_units_regular, verify_socket_path_safe,
};
pub use super::service_lifecycle::try_graceful_uds_shutdown;
use crate::cli::{ServiceArgs, ServiceSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::io_safe::write_regular_nofollow;
use cortex_core::fs_safe::create_dir_0700_nofollow;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

pub const MACOS_LAUNCHD_LABEL: &str = "com.cortex.serve";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycleAction {
    Start,
    Stop,
    Restart,
}

impl ServiceLifecycleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedServiceCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl PlannedServiceCommand {
    pub fn display_command(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceLifecyclePlan {
    pub action: ServiceLifecycleAction,
    pub dry_run: bool,
    pub platform: ServicePlatform,
    pub installed: bool,
    pub daemon_listening: bool,
    pub socket_path: PathBuf,
    pub unit_paths: Vec<PathBuf>,
    pub planned_commands: Vec<String>,
}

use cortex_core::xml_safe::xml_escape;

/// Render the canonical macOS `~/Library/LaunchAgents/com.cortex.serve.plist` LaunchAgent.
///
/// Runs `cortex serve --socket <socket_path>` directly as the user's UID (`RunAtLoad` +
/// `KeepAlive`, `ProcessType=Interactive`, `Umask=0077`) rather than `<key>Sockets</key>`
/// launchd-bound sockets: on macOS, launchd-bound sockets inherit PID 1 (`UID 0`) kernel
/// `LOCAL_PEERCRED`, which fail-closed UDS clients reject (`UDS peer_cred UID 0 does not match
/// EUID <user>`). Setting `ProcessType=Interactive` prevents macOS `launchd` from throttling
/// synchronous neural embedding and SQLite recall onto background efficiency cores.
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
    <key>ProcessType</key>
    <string>Interactive</string>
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
    let daemon_listening = is_socket_listening(socket_path);
    ServiceStatusReport {
        platform,
        installed,
        daemon_listening,
        socket_path: socket_path.to_path_buf(),
        unit_paths,
    }
}

const MAX_SERVICE_UNIT_BYTES: usize = 64 * 1024;

fn xml_unescape_basic(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract the binary path (first `<string>`) from `<key>ProgramArguments</key><array>...</array>`.
pub fn parse_macos_plist_program_bin(xml: &str) -> Option<PathBuf> {
    let after_key = xml.split_once("<key>ProgramArguments</key>")?.1;
    let after_array = after_key.split_once("<array>")?.1;
    let array_body = after_array.split_once("</array>")?.0;
    let after_str = array_body.split_once("<string>")?.1;
    let raw = xml_unescape_basic(after_str.split_once("</string>")?.0.trim());
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// Extract the executable token from `ExecStart=` in a Linux `systemd --user` `.service` unit.
pub fn parse_systemd_exec_start_bin(unit: &str) -> Option<PathBuf> {
    let mut found: Option<PathBuf> = None;
    for raw_line in unit.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some(after_eq) = trimmed
            .strip_prefix("ExecStart")
            .and_then(|s| s.trim_start().strip_prefix('='))
        else {
            continue;
        };
        let value = after_eq.trim_start();
        if value.is_empty() {
            continue;
        }
        let mut cmd = value;
        while let Some(next) = cmd
            .strip_prefix('-')
            .or_else(|| cmd.strip_prefix('@'))
            .or_else(|| cmd.strip_prefix('+'))
            .or_else(|| cmd.strip_prefix('!'))
            .or_else(|| cmd.strip_prefix(':'))
        {
            cmd = next;
        }
        let bin = if let Some(quoted) = cmd.strip_prefix('"') {
            let (mut out, mut chars, mut closed) = (String::new(), quoted.chars(), false);
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        out.push(esc);
                    }
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    out.push(c);
                }
            }
            if !closed {
                return None;
            }
            out
        } else if let Some(quoted) = cmd.strip_prefix('\'') {
            quoted[..quoted.find('\'')?].to_string()
        } else {
            cmd.split_whitespace().next().unwrap_or("").to_string()
        };
        if !bin.is_empty() {
            found = Some(PathBuf::from(bin));
        }
    }
    found
}

/// Inspect the installed service unit (`O_NOFOLLOW`, bounded `<= 64 KiB`) and parse its binary path.
pub fn inspect_installed_service_bin(
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
) -> Result<Option<PathBuf>, String> {
    verify_service_units_regular(unit_paths)?;
    let target = match platform {
        ServicePlatform::MacOsLaunchd => unit_paths.first(),
        ServicePlatform::LinuxSystemd => unit_paths
            .iter()
            .find(|p| {
                p.file_name().and_then(|n| n.to_str()) == Some(LINUX_SYSTEMD_SERVICE_NAME)
                    || p.extension().and_then(|e| e.to_str()) == Some("service")
            })
            .or_else(|| unit_paths.last()),
    };
    let Some(unit_path) = target else {
        return Ok(None);
    };
    let meta = match fs::symlink_metadata(unit_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed stating service unit `{}`: {e}",
                unit_path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing non-regular service unit path `{}`",
            unit_path.display()
        ));
    }
    if meta.len() > MAX_SERVICE_UNIT_BYTES as u64 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service unit `{}` exceeds {MAX_SERVICE_UNIT_BYTES}-byte limit",
            unit_path.display()
        ));
    }
    let content = cortex_core::fs_safe::read_to_string_nofollow(unit_path, MAX_SERVICE_UNIT_BYTES)
        .map_err(|e| {
            format!(
                "failed reading service unit `{}` via O_NOFOLLOW: {e}",
                unit_path.display()
            )
        })?;
    Ok(match platform {
        ServicePlatform::MacOsLaunchd => parse_macos_plist_program_bin(&content),
        ServicePlatform::LinuxSystemd => parse_systemd_exec_start_bin(&content),
    })
}

/// Compare an installed unit binary path against the currently running `cortex` executable path.
pub fn service_unit_bin_differs_from_current(installed_bin: &Path, current_bin: &Path) -> bool {
    let canon_installed =
        fs::canonicalize(installed_bin).unwrap_or_else(|_| installed_bin.to_path_buf());
    let canon_current = fs::canonicalize(current_bin).unwrap_or_else(|_| current_bin.to_path_buf());
    canon_installed != canon_current
}

/// Build the exact OS service manager command sequence for `start|stop|restart` without executing.
pub fn build_service_lifecycle_commands(
    action: ServiceLifecycleAction,
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
    uid: u32,
) -> Vec<PlannedServiceCommand> {
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let domain = format!("gui/{uid}");
            let plist = unit_paths
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| format!("{MACOS_LAUNCHD_LABEL}.plist"));
            match action {
                ServiceLifecycleAction::Start => vec![PlannedServiceCommand {
                    program: "launchctl".to_string(),
                    args: vec!["bootstrap".to_string(), domain, plist],
                }],
                ServiceLifecycleAction::Stop => vec![PlannedServiceCommand {
                    program: "launchctl".to_string(),
                    args: vec!["bootout".to_string(), domain, plist],
                }],
                ServiceLifecycleAction::Restart => vec![PlannedServiceCommand {
                    program: "launchctl".to_string(),
                    args: vec![
                        "kickstart".to_string(),
                        "-kp".to_string(),
                        format!("{domain}/{MACOS_LAUNCHD_LABEL}"),
                    ],
                }],
            }
        }
        ServicePlatform::LinuxSystemd => {
            let verb = action.as_str().to_string();
            vec![PlannedServiceCommand {
                program: "systemctl".to_string(),
                args: vec![
                    "--user".to_string(),
                    verb,
                    LINUX_SYSTEMD_SOCKET_NAME.to_string(),
                    LINUX_SYSTEMD_SERVICE_NAME.to_string(),
                ],
            }]
        }
    }
}

/// Build a strictly read-only `--dry-run` lifecycle plan with planned commands, unit paths, and
/// current installed/listening status (`0` OS side effects).
pub fn plan_service_lifecycle(
    action: ServiceLifecycleAction,
    platform: ServicePlatform,
    home_dir: &Path,
    cortex_home: &Path,
    socket_path: &Path,
    uid: u32,
) -> ServiceLifecyclePlan {
    let status = inspect_service_status(platform, home_dir, cortex_home, socket_path);
    let planned_commands =
        build_service_lifecycle_commands(action, platform, &status.unit_paths, uid)
            .into_iter()
            .map(|c| c.display_command())
            .collect();
    ServiceLifecyclePlan {
        action,
        dry_run: true,
        platform: status.platform,
        installed: status.installed,
        daemon_listening: status.daemon_listening,
        socket_path: status.socket_path,
        unit_paths: status.unit_paths,
        planned_commands,
    }
}

/// Return `true` when `daemon_listening` satisfies the postcondition of `action`.
#[inline]
pub(crate) const fn service_lifecycle_postcondition_ok(
    action: ServiceLifecycleAction,
    daemon_listening: bool,
) -> bool {
    match action {
        ServiceLifecycleAction::Stop => !daemon_listening,
        ServiceLifecycleAction::Start | ServiceLifecycleAction::Restart => daemon_listening,
    }
}

fn run_service_lifecycle_action(
    action: ServiceLifecycleAction,
    dry_run: bool,
    cortex_home: Option<PathBuf>,
    socket: Option<PathBuf>,
    json: bool,
    platform: ServicePlatform,
    home_dir: &Path,
) -> ExitCode {
    let cortex_home = cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let socket_path = socket.unwrap_or_else(|| cortex_home.join("run/daemon.sock"));
    let uid = crate::ipc::current_euid();

    if let Err(msg) = verify_socket_path_safe(&socket_path) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if dry_run {
        let plan =
            plan_service_lifecycle(action, platform, home_dir, &cortex_home, &socket_path, uid);
        if json {
            if let Ok(s) = serde_json::to_string_pretty(&plan) {
                println!("{s}");
            }
        } else {
            println!(
                "cortex service {} --dry-run (platform={}, installed={}, daemon_listening={}, socket={}):",
                action.as_str(),
                plan.platform.as_str(),
                plan.installed,
                plan.daemon_listening,
                plan.socket_path.display()
            );
            for p in &plan.unit_paths {
                println!("  unit: {}", p.display());
            }
            for cmd in &plan.planned_commands {
                println!("  would run: {cmd}");
            }
            if platform == ServicePlatform::MacOsLaunchd && action == ServiceLifecycleAction::Restart
            {
                println!(
                    "  note: falls back to `launchctl bootstrap` if the LaunchAgent is currently unloaded"
                );
            }
            if !plan.installed {
                println!(
                    "  note: service unit not installed yet; run 'cortex service install' first"
                );
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    let action_label = format!("cortex service {}", action.as_str());
    if let Err(msg) =
        verify_human_tty_presence_for_db(&action_label, platform.as_str(), None, false)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let status = inspect_service_status(platform, home_dir, &cortex_home, &socket_path);
    if let Err(msg) = verify_service_units_regular(&status.unit_paths) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !status.installed {
        let missing: Vec<String> = status
            .unit_paths
            .iter()
            .filter(|p| fs::symlink_metadata(p).is_err())
            .map(|p| p.display().to_string())
            .collect();
        eprintln!(
            "cortex service {}: service unit not installed (missing {}); run 'cortex service install' first",
            action.as_str(),
            missing.join(", ")
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let exec_result: Result<(String, bool), String> = match action {
        ServiceLifecycleAction::Stop => {
            stop_installed_service_verified(platform, &status.unit_paths, &socket_path, None, uid)
        }
        ServiceLifecycleAction::Start => start_installed_service_verified(
            platform,
            &status.unit_paths,
            &cortex_home,
            &socket_path,
            uid,
        ),
        ServiceLifecycleAction::Restart => restart_installed_service_verified(
            platform,
            &status.unit_paths,
            &cortex_home,
            &socket_path,
            None,
            uid,
        ),
    };

    match exec_result {
        Ok((detail, daemon_listening)) => {
            let postcondition_ok = service_lifecycle_postcondition_ok(action, daemon_listening);
            let exit_code = if postcondition_ok {
                EXIT_OK
            } else {
                CanonicalExitCode::IpcProtocolError.code()
            };
            if json {
                if let Ok(s) = serde_json::to_string_pretty(&serde_json::json!({
                    "action": action,
                    "dry_run": false,
                    "platform": platform,
                    "installed": true,
                    "daemon_listening": daemon_listening,
                    "socket_path": socket_path,
                    "unit_paths": status.unit_paths,
                    "detail": detail,
                })) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex service {}: {} (platform={}, daemon_listening={}, socket={}, detail={})",
                    action.as_str(),
                    if postcondition_ok { "OK" } else { "FAILED" },
                    platform.as_str(),
                    daemon_listening,
                    socket_path.display(),
                    detail
                );
                if action == ServiceLifecycleAction::Stop && daemon_listening {
                    eprintln!(
                        "cortex service stop: daemon socket `{}` is still listening (another foreground `cortex serve` process may still be running)",
                        socket_path.display()
                    );
                } else if !postcondition_ok {
                    let log_hint = match platform {
                        ServicePlatform::MacOsLaunchd => format!(
                            "inspect `{}`",
                            cortex_home.join("run/serve.stderr.log").display()
                        ),
                        ServicePlatform::LinuxSystemd => {
                            format!("inspect `journalctl --user -u {LINUX_SYSTEMD_SERVICE_NAME}`")
                        }
                    };
                    eprintln!(
                        "cortex service {}: daemon did not become ready on `{}` ({log_hint} and ensure no standalone `cortex serve` process is already holding the socket)",
                        action.as_str(),
                        socket_path.display()
                    );
                }
            }
            ExitCode::from(exit_code)
        }
        Err(err) => {
            eprintln!("cortex service {} failed: {err}", action.as_str());
            if err.contains("POLICY_TAMPER_DETECTED") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::IpcProtocolError)
            }
        }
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

            if let Err(e) = create_dir_0700_nofollow(&cortex_home.join("run")) {
                eprintln!("cortex service install failed creating 0700 run dir: {e}");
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
                    if is_socket_listening(&socket_path) {
                        format!(
                            "wrote plist; an active daemon is still listening on {} — stop it first and run `cortex service start`",
                            socket_path.display()
                        )
                    } else {
                        let _ = Command::new("launchctl")
                            .args(["enable", &domain_service])
                            .output();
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
                            Ok(o) if o.status.success() => {
                                "launchd service bootstrapped".to_string()
                            }
                            Ok(o) => format!(
                                "wrote plist; run `launchctl bootstrap {domain} {plist}` manually ({})",
                                String::from_utf8_lossy(&o.stderr).trim()
                            ),
                            Err(e) => format!("wrote plist; launchctl invocation skipped ({e})"),
                        }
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
        ServiceSubcommand::Start {
            dry_run,
            cortex_home,
            socket,
            json,
        } => run_service_lifecycle_action(
            ServiceLifecycleAction::Start,
            dry_run,
            cortex_home,
            socket,
            json,
            platform,
            &home_dir,
        ),
        ServiceSubcommand::Stop {
            dry_run,
            cortex_home,
            socket,
            json,
        } => run_service_lifecycle_action(
            ServiceLifecycleAction::Stop,
            dry_run,
            cortex_home,
            socket,
            json,
            platform,
            &home_dir,
        ),
        ServiceSubcommand::Restart {
            dry_run,
            cortex_home,
            socket,
            json,
        } => run_service_lifecycle_action(
            ServiceLifecycleAction::Restart,
            dry_run,
            cortex_home,
            socket,
            json,
            platform,
            &home_dir,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::service_lifecycle::poll_socket_listening_until;
    use crate::harnesses::patch_shell_scan::detect_forbidden_governance_shell_bypass;
    use std::time::Duration;

    #[test]
    fn lifecycle_plan_renders_macos_and_linux_commands_without_side_effects() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!(
            "cx-svc-plan-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        let home = root.join("home");
        let ch = root.join("ch");
        let sock = ch.join("run/daemon.sock");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&ch).expect("mkdir ch");

        let plist_path = home.join("Library/LaunchAgents/com.cortex.serve.plist");

        let mac_start = plan_service_lifecycle(
            ServiceLifecycleAction::Start,
            ServicePlatform::MacOsLaunchd,
            &home,
            &ch,
            &sock,
            501,
        );
        assert!(mac_start.dry_run);
        assert!(!mac_start.installed);
        assert!(!mac_start.daemon_listening);
        assert_eq!(mac_start.unit_paths, vec![plist_path.clone()]);
        assert_eq!(
            mac_start.planned_commands,
            vec![format!("launchctl bootstrap gui/501 {}", plist_path.display())]
        );

        let mac_stop = plan_service_lifecycle(
            ServiceLifecycleAction::Stop,
            ServicePlatform::MacOsLaunchd,
            &home,
            &ch,
            &sock,
            501,
        );
        assert_eq!(
            mac_stop.planned_commands,
            vec![format!("launchctl bootout gui/501 {}", plist_path.display())]
        );

        let mac_restart = plan_service_lifecycle(
            ServiceLifecycleAction::Restart,
            ServicePlatform::MacOsLaunchd,
            &home,
            &ch,
            &sock,
            501,
        );
        assert_eq!(
            mac_restart.planned_commands,
            vec![format!("launchctl kickstart -kp gui/501/{MACOS_LAUNCHD_LABEL}")]
        );

        // Zero side effects: neither LaunchAgents nor systemd directories created.
        assert!(!plist_path.exists());
        assert!(!home.join(".config/systemd/user").exists());

        // Linux systemd --user commands for start/stop/restart.
        for (action, verb) in [
            (ServiceLifecycleAction::Start, "start"),
            (ServiceLifecycleAction::Stop, "stop"),
            (ServiceLifecycleAction::Restart, "restart"),
        ] {
            let lin = plan_service_lifecycle(
                action,
                ServicePlatform::LinuxSystemd,
                &home,
                &ch,
                &sock,
                1000,
            );
            assert!(lin.dry_run);
            assert!(!lin.installed);
            assert_eq!(lin.unit_paths.len(), 2);
            assert_eq!(
                lin.planned_commands,
                vec![format!(
                    "systemctl --user {verb} {LINUX_SYSTEMD_SOCKET_NAME} {LINUX_SYSTEMD_SERVICE_NAME}"
                )]
            );
        }

        // Governance shell bypass scanner blocks all three lifecycle subcommands.
        for cmd in [
            "cortex service start",
            "cortex service stop",
            "cortex service restart",
        ] {
            assert!(
                detect_forbidden_governance_shell_bypass(cmd).is_some(),
                "expected governance_bypass to block `{cmd}`"
            );
        }

        // Lifecycle postcondition must reject failed start/restart and unstopped daemon.
        assert!(service_lifecycle_postcondition_ok(ServiceLifecycleAction::Start, true));
        assert!(!service_lifecycle_postcondition_ok(ServiceLifecycleAction::Start, false));
        assert!(service_lifecycle_postcondition_ok(ServiceLifecycleAction::Restart, true));
        assert!(!service_lifecycle_postcondition_ok(ServiceLifecycleAction::Restart, false));
        assert!(service_lifecycle_postcondition_ok(ServiceLifecycleAction::Stop, false));
        assert!(!service_lifecycle_postcondition_ok(ServiceLifecycleAction::Stop, true));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn try_graceful_uds_shutdown_returns_false_when_not_listening_and_stops_live_daemon() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = PathBuf::from(format!(
            "/tmp/cx-svc-uds-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        assert!(
            Command::new("git")
                .current_dir(&repo)
                .args(["init", "-q"])
                .status()
                .expect("git init")
                .success()
        );
        let _ = cortex_core::ipc_auth::ensure_ws_cap_token(&repo).expect("ws_cap token");

        let sock = root.join("run/daemon.sock");
        // Offline socket returns Ok(false) without error.
        assert!(!try_graceful_uds_shutdown(&sock, Some(&repo)).expect("offline check"));

        let db_path = root.join("cortex.sqlite");
        let engine =
            std::sync::Arc::new(cortex_core::CortexEngine::open(&db_path, None, None, None, 2).expect("engine"));
        let state = std::sync::Arc::new(crate::serve::DaemonState::with_cortex_engine(
            crate::serve::DaemonConfig {
                socket_path: sock.clone(),
                ..crate::serve::DaemonConfig::default()
            },
            engine,
        ));

        let rt = crate::runtime_init::build_tokio_runtime(2).expect("rt");
        let listener = rt.block_on(async { crate::ipc::bind_unix_socket_0600(&sock).expect("bind") });
        let st_bg = std::sync::Arc::clone(&state);
        let server_handle = std::thread::spawn(move || {
            rt.block_on(async move {
                crate::serve::serve_with_listener(listener, st_bg)
                    .await
                    .expect("serve_with_listener");
            });
        });

        assert!(poll_socket_listening_until(
            &sock,
            true,
            Duration::from_secs(2),
            Duration::from_millis(20),
        ));

        // Clean human UDS shutdown stops the live daemon gracefully (`DC-4`).
        let sent = try_graceful_uds_shutdown(&sock, Some(&repo))
            .expect("graceful UDS shutdown should succeed for human peer");
        assert!(sent);
        assert!(state.shutdown_flag.load(std::sync::atomic::Ordering::SeqCst));
        server_handle.join().expect("daemon thread exited cleanly");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repo_on_disk_service_templates_match_canonical_macos_and_linux_renderers() {
        let services_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../services");

        let plist_disk = fs::read_to_string(services_dir.join("com.cortex.serve.plist"))
            .expect("read services/com.cortex.serve.plist");
        let expected_plist = render_macos_launchd_plist(
            Path::new("__CORTEX_BIN__"),
            Path::new("__CORTEX_HOME__/.cortex"),
            Path::new("__CORTEX_HOME__/.cortex/run/daemon.sock"),
        );
        assert_eq!(
            plist_disk, expected_plist,
            "services/com.cortex.serve.plist drifted from render_macos_launchd_plist()"
        );
        assert!(!plist_disk.contains("--launchd-socket"));
        assert!(!plist_disk.contains("<key>Sockets</key>"));
        assert!(plist_disk.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist_disk.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));

        let (expected_socket, expected_service) = render_linux_systemd_units(
            Path::new("%h/.local/bin/cortex"),
            Path::new("%h/.cortex"),
            Path::new("%h/.cortex/run/daemon.sock"),
        );
        let socket_disk = fs::read_to_string(services_dir.join("cortex-serve.socket"))
            .expect("read services/cortex-serve.socket");
        let service_disk = fs::read_to_string(services_dir.join("cortex-serve.service"))
            .expect("read services/cortex-serve.service");
        assert_eq!(
            socket_disk, expected_socket,
            "services/cortex-serve.socket drifted from render_linux_systemd_units()"
        );
        assert_eq!(
            service_disk, expected_service,
            "services/cortex-serve.service drifted from render_linux_systemd_units()"
        );
    }
}
