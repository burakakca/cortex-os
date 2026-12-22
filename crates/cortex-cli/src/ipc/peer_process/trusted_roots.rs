//! Trusted PID-1 session root verification tables for macOS and Linux (`C2`, `ADR-0005`).
//!
//! Explicitly allowlists genuine user session managers, terminals, and IDEs residing in verified
//! system/application prefixes (plus user-owned non-symlink macOS `~/Applications/*.app` and
//! `~/Library/Application Support/iTerm2/iTermServer-*`) while unconditionally rejecting:
//! - generic shells/interpreters (`sh`, `bash`, `zsh`, `python*`, `node`, `env`, `setsid`, etc.)
//! - unprivileged user-spawned detached multiplexers (`tmux`, `screen`, `zellij`,
//!   `wezterm-mux-server`) as self-authenticating PID-1 roots (`env -i tmux -L sub new-session -d`)
//! - arbitrary `/tmp` or workspace binaries
//!
//! Optional site-local overrides are loaded ONLY from root-owned, non-group/world-writable
//! `/etc/cortex/trusted_session_roots` (`AX-002`).

#![forbid(unsafe_code)]

use cortex_sys::proc::ProcInfo;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};
#[cfg(any(target_os = "macos", test))]
use std::path::PathBuf;

const ADMIN_TRUSTED_SESSION_ROOTS_PATH: &str = "/etc/cortex/trusted_session_roots";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OsPlatform {
    #[cfg(any(target_os = "macos", test))]
    MacOs,
    Linux,
}

/// Load optional admin-only trusted session root executable paths from
/// `/etc/cortex/trusted_session_roots` (strictly root-owned, non-group/world-writable,
/// `O_NOFOLLOW`, regular file). NEVER reads from environment variables (`AX-002`).
pub(crate) fn load_admin_trusted_session_roots() -> Vec<String> {
    load_admin_trusted_session_roots_from(Path::new(ADMIN_TRUSTED_SESSION_ROOTS_PATH))
}

pub(crate) fn load_admin_trusted_session_roots_from(path: &Path) -> Vec<String> {
    let Ok(meta_link) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta_link.file_type().is_symlink() || !meta_link.is_file() {
        return Vec::new();
    }
    let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || (meta.mode() & 0o022) != 0
        || meta.len() > 16_384
    {
        return Vec::new();
    }
    let mut raw = String::new();
    if (&mut f).take(16_385).read_to_string(&mut raw).is_err() || raw.len() > 16_384 {
        return Vec::new();
    }
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && l.starts_with('/') && !l.contains(".."))
        .map(ToOwned::to_owned)
        .collect()
}

/// Generic shells and script interpreters that MUST NEVER be accepted as PID-1 session roots.
fn is_generic_shell_or_interpreter_name(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ash"
            | "ksh"
            | "mksh"
            | "csh"
            | "tcsh"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "ruby"
            | "perl"
            | "php"
            | "env"
            | "nohup"
            | "setsid"
            | "timeout"
            | "xargs"
            | "cortex"
    ) || lower.starts_with("python")
}

pub(crate) fn has_unsafe_exe_path(path: &str) -> bool {
    path.is_empty()
        || !path.starts_with('/')
        || path.contains('\0')
        || path.ends_with(" (deleted)")
        || Path::new(path)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

#[cfg(any(target_os = "macos", test))]
fn macos_app_bundle_name(exe_path: &str) -> Option<&str> {
    let idx = exe_path.find(".app/")?;
    let prefix = &exe_path[..idx + 4];
    prefix.rsplit('/').next()
}

#[cfg(any(target_os = "macos", test))]
fn is_known_macos_app_bundle(bundle: &str) -> bool {
    matches!(
        bundle,
        "Terminal.app"
            | "iTerm.app"
            | "iTerm2.app"
            | "WezTerm.app"
            | "Alacritty.app"
            | "kitty.app"
            | "Ghostty.app"
            | "Warp.app"
            | "Hyper.app"
            | "Rio.app"
            | "Tabby.app"
            | "Cursor.app"
            | "Visual Studio Code.app"
            | "Visual Studio Code - Insiders.app"
            | "Antigravity.app"
            | "Windsurf.app"
            | "Zed.app"
            | "Xcode.app"
            | "loginwindow.app"
    )
}

#[cfg(any(target_os = "macos", test))]
fn is_world_writable(mode: u32) -> bool {
    (mode & 0o002) != 0
}

/// Verify that `exe_path` lies strictly under `home` (matching raw or canonicalized `home`),
/// contains zero symlink components from `home` down to `exe_path`, and resolves to a regular
/// file owned by `expected_uid` (`uid == euid`).
#[cfg(any(target_os = "macos", test))]
fn verify_user_owned_non_symlink_exe(
    exe_path: &str,
    home: &Path,
    expected_uid: u32,
) -> Option<PathBuf> {
    let hmeta = fs::symlink_metadata(home).ok()?;
    if hmeta.file_type().is_symlink()
        || !hmeta.is_dir()
        || hmeta.uid() != expected_uid
        || is_world_writable(hmeta.mode())
    {
        return None;
    }
    let canon_home = fs::canonicalize(home).ok()?;
    let target = Path::new(exe_path);
    let (anchor, rel) = if let Ok(r) = target.strip_prefix(home) {
        (home, r)
    } else if let Ok(r) = target.strip_prefix(&canon_home) {
        (canon_home.as_path(), r)
    } else {
        return None;
    };

    let mut cur = anchor.to_path_buf();
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if comps.is_empty() {
        return None;
    }

    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink()
            || meta.uid() != expected_uid
            || is_world_writable(meta.mode())
        {
            return None;
        }
        if idx + 1 < comps.len() {
            if !meta.is_dir() {
                return None;
            }
        } else if !meta.is_file() {
            return None;
        }
    }

    // Re-open leaf with `O_NOFOLLOW | O_NONBLOCK` to defeat symlink swap TOCTOU.
    let leaf = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&cur)
        .ok()?;
    let leaf_meta = leaf.metadata().ok()?;
    if !leaf_meta.is_file()
        || leaf_meta.uid() != expected_uid
        || is_world_writable(leaf_meta.mode())
    {
        return None;
    }

    Some(rel.to_path_buf())
}

#[cfg(any(target_os = "macos", test))]
fn is_valid_iterm_server_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("iTermServer-") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(any(target_os = "macos", test))]
fn is_trusted_macos_user_root_path(
    info: &ProcInfo,
    exe_path: &str,
    expected_uid: u32,
    home_dir: Option<&Path>,
) -> bool {
    let Some(home) = home_dir else {
        return false;
    };
    if info.uid != expected_uid {
        return false;
    }
    let Some(base) = Path::new(exe_path).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if is_generic_shell_or_interpreter_name(base) {
        return false;
    }
    let Some(rel) = verify_user_owned_non_symlink_exe(exe_path, home, expected_uid) else {
        return false;
    };
    let segs: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect();

    // 1. User-owned `~/Applications/<KnownBundle>.app/Contents/MacOS/...`
    if segs.len() >= 4
        && segs[0] == "Applications"
        && is_known_macos_app_bundle(segs[1])
        && segs[2] == "Contents"
        && matches!(segs[3], "MacOS" | "Frameworks" | "Helpers")
    {
        return true;
    }

    // 2. User-owned `~/Library/Application Support/iTerm2/iTermServer-*`
    if segs.len() == 4
        && segs[0] == "Library"
        && segs[1] == "Application Support"
        && segs[2] == "iTerm2"
        && is_valid_iterm_server_name(segs[3])
    {
        return true;
    }

    false
}

#[cfg(any(target_os = "macos", test))]
fn is_trusted_macos_root_path(
    info: &ProcInfo,
    exe_path: &str,
    expected_uid: u32,
    home_dir: Option<&Path>,
) -> bool {
    if has_unsafe_exe_path(exe_path) {
        return false;
    }
    let trusted_prefix = exe_path.starts_with("/System/")
        || exe_path.starts_with("/Applications/")
        || exe_path.starts_with("/usr/bin/")
        || exe_path.starts_with("/usr/sbin/")
        || exe_path.starts_with("/usr/libexec/")
        || exe_path.starts_with("/opt/homebrew/")
        || exe_path.starts_with("/usr/local/bin/")
        || exe_path.starts_with("/usr/local/Cellar/")
        || exe_path.starts_with("/usr/local/opt/")
        || exe_path.starts_with("/nix/store/");
    if !trusted_prefix {
        return is_trusted_macos_user_root_path(info, exe_path, expected_uid, home_dir);
    }

    let Some(base) = Path::new(exe_path).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if is_generic_shell_or_interpreter_name(base) {
        return false;
    }

    if let Some(bundle) = macos_app_bundle_name(exe_path)
        && is_known_macos_app_bundle(bundle)
    {
        return true;
    }

    // Note: unprivileged detached multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`)
    // are intentionally excluded from self-authenticating PID-1 roots (`C2`: prevents
    // `env -i tmux -L sub new-session -d` quarantine escape). Site admins may opt in explicitly
    // via root-owned `/etc/cortex/trusted_session_roots`.
    matches!(
        base,
        "loginwindow"
            | "WindowServer"
            | "Terminal"
            | "iTerm2"
            | "WezTerm"
            | "wezterm-gui"
            | "Alacritty"
            | "alacritty"
            | "kitty"
            | "Ghostty"
            | "ghostty"
            | "sshd"
            | "sshd-session"
            | "sshd-keygen-wrapper"
            | "login"
            | "Cursor"
            | "Code"
            | "Antigravity"
            | "zed"
    )
}

fn is_trusted_linux_ide_or_terminal_basename(base: &str) -> bool {
    matches!(
        base,
        "gnome-terminal-server"
            | "gnome-terminal"
            | "konsole"
            | "alacritty"
            | "kitty"
            | "wezterm-gui"
            | "ghostty"
            | "foot"
            | "footclient"
            | "xterm"
            | "urxvt"
            | "urxvtd"
            | "tilix"
            | "xfce4-terminal"
            | "mate-terminal"
            | "terminator"
            | "warp"
            | "warp-terminal"
            | "sway"
            | "Hyprland"
            | "gnome-session-binary"
            | "plasma_session"
            | "code"
            | "code-insiders"
            | "cursor"
            | "antigravity"
            | "windsurf"
            | "zed"
            | "zed-editor"
    )
}

fn is_trusted_linux_root_path(exe_path: &str) -> bool {
    if has_unsafe_exe_path(exe_path) {
        return false;
    }
    let Some(base) = Path::new(exe_path).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if is_generic_shell_or_interpreter_name(base) {
        return false;
    }

    // Legitimate Linux desktop IDE & GNOME terminal installation prefixes (`C2` lockout fix).
    if exe_path.starts_with("/usr/share/code/")
        || exe_path.starts_with("/usr/share/code-insiders/")
        || exe_path.starts_with("/usr/share/cursor/")
        || exe_path.starts_with("/usr/share/antigravity/")
    {
        return matches!(base, "code" | "code-insiders" | "cursor" | "antigravity");
    }
    if exe_path.starts_with("/usr/lib/gnome-terminal/") {
        return matches!(base, "gnome-terminal-server" | "gnome-terminal");
    }
    // GitHub-hosted Linux runner supervisor (systemd PID-1 non-interactive compute agent;
    // exact canonical path only, zero prefix wildcard, zero env-var trust per `ADR-0005`).
    if exe_path == "/opt/hca/hosted-compute-agent" {
        return true;
    }
    if exe_path.starts_with("/opt/") {
        return is_trusted_linux_ide_or_terminal_basename(base);
    }

    let trusted_prefix = exe_path.starts_with("/usr/lib/systemd/")
        || exe_path.starts_with("/lib/systemd/")
        || exe_path.starts_with("/usr/bin/")
        || exe_path.starts_with("/bin/")
        || exe_path.starts_with("/usr/sbin/")
        || exe_path.starts_with("/sbin/")
        || exe_path.starts_with("/usr/libexec/")
        || exe_path.starts_with("/usr/local/bin/")
        || exe_path.starts_with("/nix/store/")
        || exe_path.starts_with("/run/current-system/sw/bin/");
    if !trusted_prefix {
        return false;
    }

    // Note: unprivileged detached multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`)
    // are intentionally excluded from self-authenticating PID-1 roots (`C2`).
    matches!(
        base,
        "systemd" | "sshd" | "sshd-session" | "login" | "su" | "sudo"
    ) || is_trusted_linux_ide_or_terminal_basename(base)
}

pub(crate) fn is_systemd_user_root(info: &ProcInfo) -> bool {
    let Some(exe) = info.exe_path.as_deref() else {
        return false;
    };
    Path::new(exe)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|b| b == "systemd")
}

pub(crate) fn is_trusted_session_root_with_home(
    info: &ProcInfo,
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    home_dir: Option<&Path>,
) -> bool {
    let Some(exe) = info.exe_path.as_deref() else {
        return false;
    };
    if extra_trusted_roots.iter().any(|allowed| allowed == exe) && !has_unsafe_exe_path(exe) {
        return true;
    }
    match platform {
        #[cfg(any(target_os = "macos", test))]
        OsPlatform::MacOs => is_trusted_macos_root_path(info, exe, expected_uid, home_dir),
        OsPlatform::Linux => {
            let _ = (expected_uid, home_dir);
            is_trusted_linux_root_path(exe)
        }
    }
}
