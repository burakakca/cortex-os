//! PowerShell obfuscation normalization and encoded-command fail-closed checks for shell guards.

#![forbid(unsafe_code)]

use super::cmd_classifier::cmd_base_lower;
use super::shell_lexer::ParsedShell;

pub(crate) fn is_powershell_bin(base_low: &str) -> bool {
    matches!(base_low, "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe")
}

/// Strip a PowerShell dash parameter prefix (`-`, `\u{2013}`, `\u{2014}`, `\u{2015}`) — never `'/'`,
/// so Unix absolute paths like `/abs/ws/src` or `/etc/passwd` are never misclassified as flags.
pub(crate) fn strip_powershell_dash_prefix(tok: &str) -> Option<&str> {
    let trimmed = tok.trim();
    let rest = trimmed
        .strip_prefix('-')
        .or_else(|| trimmed.strip_prefix('\u{2013}'))
        .or_else(|| trimmed.strip_prefix('\u{2014}'))
        .or_else(|| trimmed.strip_prefix('\u{2015}'))?;
    (!rest.is_empty()).then_some(rest)
}

/// Strip a `pwsh`/`powershell` CLI executable flag prefix (dash prefixes, or Windows-style `'/'`
/// strictly when the flag portion before `:`/`=` is non-empty ASCII letters and contains no second
/// `'/'` or `'\\'`, ensuring Unix absolute paths like `/etc/passwd` or `/ws/.env` stay operands).
pub(crate) fn strip_powershell_flag_prefix(tok: &str) -> Option<&str> {
    if let Some(rest) = strip_powershell_dash_prefix(tok) {
        return Some(rest);
    }
    let trimmed = tok.trim();
    let rest = trimmed.strip_prefix('/')?;
    if rest.contains(['/', '\\']) {
        return None;
    }
    let head = rest.split([':', '=']).next().unwrap_or(rest);
    (!head.is_empty() && head.bytes().all(|b| b.is_ascii_alphabetic())).then_some(rest)
}

/// Return `true` iff `head` (lowercased flag name before `:`/`=`) matches `-WorkingDirectory` / `-wd`
/// or an unambiguous prefix (`-wo`..`-workingdirectory`).
pub(crate) fn is_pwsh_workdir_flag_head(head: &str) -> bool {
    head == "wd" || (head.len() >= 2 && "workingdirectory".starts_with(head))
}

fn is_pwsh_payload_boundary_head(head: &str) -> bool {
    head == "c"
        || head == "f"
        || (head.len() >= 2 && ("command".starts_with(head) || "file".starts_with(head)))
}

/// Return `true` iff `tok` is a `pwsh`/`powershell` executable flag that consumes the following
/// argument token (when not colon/equals-bound).
pub(crate) fn is_powershell_value_flag(tok: &str) -> bool {
    let Some(rest) = strip_powershell_flag_prefix(tok) else {
        return false;
    };
    if rest.contains([':', '=']) {
        return false;
    }
    let low = rest.to_ascii_lowercase();
    is_pwsh_workdir_flag_head(&low)
        || matches!(low.as_str(), "ep" | "if" | "of" | "w")
        || (low.len() >= 2
            && ("executionpolicy".starts_with(&low)
                || "inputformat".starts_with(&low)
                || "outputformat".starts_with(&low)
                || "windowstyle".starts_with(&low)
                || "custompipename".starts_with(&low)
                || "settingsfile".starts_with(&low)))
        || (low.len() >= 4
            && ("configurationname".starts_with(&low) || "configurationfile".starts_with(&low)))
}

/// Return `true` iff `tok` is a `pwsh` value flag whose next argument is a filesystem path
/// (`-SettingsFile`, `-ConfigurationFile`) and therefore must be classified as an operand.
pub(crate) fn is_powershell_file_value_flag(tok: &str) -> bool {
    let Some(rest) = strip_powershell_flag_prefix(tok) else {
        return false;
    };
    if rest.contains([':', '=']) {
        return false;
    }
    let low = rest.to_ascii_lowercase();
    (low.len() >= 2 && "settingsfile".starts_with(&low))
        || (low.len() >= 14 && "configurationfile".starts_with(&low))
}

/// Return `true` iff `tok` is a recognized switch/value flag for `pwsh`/`powershell` when prefixed
/// with `'/'` (preventing unknown `/foo` paths from being dropped as `ArgRole::FlagOnly`).
pub(crate) fn is_known_pwsh_slash_flag(rest: &str) -> bool {
    let head = rest.split([':', '=']).next().unwrap_or(rest).to_ascii_lowercase();
    matches!(
        head.as_str(),
        "c" | "f" | "e" | "ec" | "wd" | "ep" | "if" | "of" | "w" | "v" | "h" | "nop" | "noni"
            | "nol" | "noe" | "sta" | "mta" | "l" | "login" | "noprofile" | "noninteractive"
            | "nologo" | "noexit" | "version" | "help" | "command" | "file" | "encodedcommand"
            | "workingdirectory" | "executionpolicy" | "inputformat" | "outputformat"
            | "windowstyle" | "custompipename" | "configurationname" | "configurationfile"
            | "settingsfile"
    )
}

/// Stateful `-WorkingDirectory` / `-wd` tracker synchronized with [`is_powershell_value_flag`]
/// so value-taking flags like `-CustomPipeName -c` cannot poison `saw_dd` before `-WorkingDirectory`.
#[derive(Debug, Default)]
pub(crate) struct PwshWorkdirTracker {
    expect_wd: bool,
    expect_other_val: bool,
    saw_dd: bool,
}

impl PwshWorkdirTracker {
    pub(crate) fn reset(&mut self) {
        self.expect_wd = false;
        self.expect_other_val = false;
        self.saw_dd = false;
    }

    pub(crate) fn feed<'a>(&mut self, active_cmd: Option<&str>, tok: &'a str) -> Option<&'a str> {
        let is_ps = active_cmd.is_some_and(is_powershell_bin);
        let is_sp = active_cmd.is_some_and(|c| matches!(c, "start-process" | "saps" | "start"));
        if !is_ps && !is_sp {
            return None;
        }
        if self.expect_wd {
            self.expect_wd = false;
            return Some(tok);
        }
        if self.expect_other_val {
            self.expect_other_val = false;
            return None;
        }
        if self.saw_dd {
            return None;
        }
        if tok == "--" {
            self.saw_dd = true;
            return None;
        }
        let rest = if is_ps {
            strip_powershell_flag_prefix(tok)?
        } else {
            strip_powershell_dash_prefix(tok)?
        };
        if let Some((flag, val)) = rest.split_once([':', '=']) {
            let low = flag.to_ascii_lowercase();
            return (is_pwsh_workdir_flag_head(&low) && !val.is_empty()).then_some(val);
        }
        let low = rest.to_ascii_lowercase();
        if is_pwsh_workdir_flag_head(&low) {
            self.expect_wd = true;
        } else if is_ps && is_pwsh_payload_boundary_head(&low) {
            self.saw_dd = true;
        } else if is_ps && is_powershell_value_flag(tok) {
            self.expect_other_val = true;
        }
        None
    }
}

pub(crate) fn is_dedicated_powershell_tool(tool_name: &str) -> bool {
    let tool_low = tool_name.trim().to_ascii_lowercase();
    is_powershell_bin(&tool_low)
        || tool_low.contains("powershell")
        || tool_low.ends_with("__pwsh")
        || tool_low.ends_with("_pwsh")
}

pub(crate) fn is_powershell_encoded_flag(tok: &str) -> bool {
    let Some(rest) = strip_powershell_flag_prefix(tok) else {
        return false;
    };
    let low = rest.to_ascii_lowercase();
    let flag = low.split([':', '=']).next().unwrap_or(&low);
    flag == "e"
        || flag == "ec"
        || (flag.len() >= 2 && "encodedcommand".starts_with(flag))
}

fn is_powershell_payload_boundary_flag(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed == "--" {
        return true;
    }
    let Some(rest) = strip_powershell_flag_prefix(trimmed) else {
        return false;
    };
    let low = rest.to_ascii_lowercase();
    let flag = low.split([':', '=']).next().unwrap_or(&low);
    is_pwsh_payload_boundary_head(flag)
}

fn word_subtokens_match_pwsh_bin(raw: &str) -> bool {
    let stripped = raw.trim().trim_matches(['"', '\'']);
    if is_powershell_bin(&cmd_base_lower(stripped)) {
        return true;
    }
    if let Some((lhs, rhs)) = stripped.split_once([':', '='])
        && strip_powershell_flag_prefix(lhs).is_some()
        && is_powershell_bin(&cmd_base_lower(rhs.trim_matches(['"', '\''])))
    {
        return true;
    }
    stripped
        .split(|c: char| c.is_whitespace() || c == ',')
        .any(|part| is_powershell_bin(&cmd_base_lower(part.trim_matches(['"', '\'']))))
}

fn start_process_args_have_encoded_flag(slice: &[super::shell_lexer::ShellWord]) -> bool {
    let mut expect_val = false;
    for w in slice.iter().skip(1) {
        let raw = w.assembled.trim();
        let body = if let Some((lhs, rhs)) = raw.split_once([':', '='])
            && !lhs.contains(char::is_whitespace)
            && strip_powershell_dash_prefix(lhs).is_some()
        {
            let fl = strip_powershell_dash_prefix(lhs).unwrap_or("").to_ascii_lowercase();
            if matches!(fl.as_str(), "argumentlist" | "args" | "arg") {
                rhs.trim()
            } else {
                continue;
            }
        } else {
            raw
        };
        for part in body.split(|c: char| c.is_whitespace() || c == ',') {
            let tok = part.trim_matches(['"', '\'']);
            if tok.is_empty() || is_powershell_bin(&cmd_base_lower(tok)) {
                continue;
            }
            if expect_val {
                expect_val = false;
                continue;
            }
            if let Some(rest) = strip_powershell_dash_prefix(tok)
                && matches!(
                    rest.to_ascii_lowercase().as_str(),
                    "filepath" | "file" | "argumentlist" | "args" | "arg" | "wait" | "nonewwindow"
                        | "passthru" | "workingdirectory" | "wd" | "verb" | "windowstyle"
                )
            {
                continue;
            }
            if is_powershell_encoded_flag(tok) {
                return true;
            }
            if is_powershell_value_flag(tok) {
                expect_val = true;
                continue;
            }
            if is_powershell_payload_boundary_flag(tok) {
                return false;
            }
        }
    }
    false
}

/// Return `true` iff a parsed command invokes `pwsh`/`powershell` (directly, through command
/// wrappers like `env`/`command`/`timeout`/`nohup`, or via `Start-Process` regardless of
/// parameter ordering or single-string `-ArgumentList`) with `-EncodedCommand` (`-enc`/`-e`/`-ec`,
/// including colon-, equals-, or Unicode-dash-prefixed forms).
pub(crate) fn has_powershell_encoded_command(parsed: &ParsedShell) -> bool {
    let words = &parsed.words;
    let mut start = 0usize;
    while start < words.len() {
        let cid = words[start].cmd_idx;
        let mut end = start + 1;
        while end < words.len() && words[end].cmd_idx == cid {
            end += 1;
        }
        let slice = &words[start..end];
        let unwrapped_idx =
            super::cortex_cli_policy::find_unwrapped_cmd_word_idx(words, cid).map(|(gi, _)| gi);
        let cmd_base = cmd_base_lower(&slice[0].assembled);
        let unwrapped_base = unwrapped_idx.map(|gi| cmd_base_lower(&words[gi].assembled));
        let is_start_process_cmd = matches!(cmd_base.as_str(), "start-process" | "saps" | "start")
            || unwrapped_base
                .as_deref()
                .is_some_and(|b| matches!(b, "start-process" | "saps" | "start"));
        if is_start_process_cmd {
            let targets_pwsh = slice
                .iter()
                .skip(1)
                .any(|w| word_subtokens_match_pwsh_bin(&w.assembled));
            if targets_pwsh && start_process_args_have_encoded_flag(slice) {
                return true;
            }
        } else {
            let ps_word_idx = if is_powershell_bin(&cmd_base) {
                Some(start)
            } else if unwrapped_base.as_deref().is_some_and(is_powershell_bin) {
                unwrapped_idx
            } else {
                None
            };
            if let Some(ps_idx) = ps_word_idx {
                let mut expect_val = false;
                for w in &words[ps_idx + 1..end] {
                    if expect_val {
                        expect_val = false;
                        continue;
                    }
                    if is_powershell_encoded_flag(&w.assembled) {
                        return true;
                    }
                    if is_powershell_value_flag(&w.assembled) {
                        expect_val = true;
                        continue;
                    }
                    if is_powershell_payload_boundary_flag(&w.assembled) {
                        break;
                    }
                }
            }
        }
        start = end;
    }
    false
}

/// Return `true` iff PowerShell backtick/concat/Start-Process normalization should run alongside POSIX scanning.
pub(crate) fn should_normalize_powershell(tool_name: &str, cmd: &str) -> bool {
    if is_dedicated_powershell_tool(tool_name) {
        return true;
    }
    let low = cmd.to_ascii_lowercase();
    low.contains("pwsh")
        || low.contains("powershell")
        || low.contains("invoke-expression")
        || low.contains("invoke-command")
        || low.contains("start-process")
        || low.starts_with("saps ")
        || low.contains(" saps ")
        || low.contains(";saps ")
        || low.starts_with("icm ")
        || low.contains(" icm ")
        || low.contains(";icm ")
        || low.starts_with("iex ")
        || low.starts_with("iex(")
        || low.contains(";iex ")
        || low.contains(";iex(")
        || low.contains(" iex ")
        || low.contains(" iex(")
        || low.contains("|iex")
        || low.contains("| iex")
}
