//! Dynamic 5-section root `cortex --help` renderer derived directly from
//! `Cli::command().get_subcommands()` and locked by an exhaustive CI parity test.

#![forbid(unsafe_code)]

use crate::cli::Cli;
use crate::fmt::OutputMode;
use clap::{Command, CommandFactory};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;

/// Top-level functional grouping for visible `cortex` subcommands in `cortex --help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HelpGroup {
    DailyDiagnostics,
    GovernanceApprovals,
    RulesPolicyVerification,
    SetupWorkspaceTools,
    DaemonMaintenanceSync,
}

impl HelpGroup {
    pub const ALL: [Self; 5] = [
        Self::DailyDiagnostics,
        Self::GovernanceApprovals,
        Self::RulesPolicyVerification,
        Self::SetupWorkspaceTools,
        Self::DaemonMaintenanceSync,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::DailyDiagnostics => "Daily & Diagnostics",
            Self::GovernanceApprovals => "Governance & Approvals (/dev/tty)",
            Self::RulesPolicyVerification => "Rules, Policy & Verification",
            Self::SetupWorkspaceTools => "Setup & Workspace Tools",
            Self::DaemonMaintenanceSync => "Daemon, Maintenance & Sync",
        }
    }
}

/// Exhaustive ordered group assignment for every visible (non-hidden) top-level `cortex`
/// subcommand. CI enforces 1:1 parity with `Cli::command().get_subcommands()`.
pub const SUBCOMMAND_HELP_GROUPS: &[(&str, HelpGroup)] = &[
    // Daily & Diagnostics
    ("status", HelpGroup::DailyDiagnostics),
    ("inbox", HelpGroup::DailyDiagnostics),
    ("doctor", HelpGroup::DailyDiagnostics),
    ("lint", HelpGroup::DailyDiagnostics),
    ("recall", HelpGroup::DailyDiagnostics),
    ("stats", HelpGroup::DailyDiagnostics),
    ("audit", HelpGroup::DailyDiagnostics),
    // Governance & Approvals (/dev/tty)
    ("approve", HelpGroup::GovernanceApprovals),
    ("reject", HelpGroup::GovernanceApprovals),
    ("decide", HelpGroup::GovernanceApprovals),
    ("adr", HelpGroup::GovernanceApprovals),
    ("grant", HelpGroup::GovernanceApprovals),
    ("consolidate", HelpGroup::GovernanceApprovals),
    ("tui", HelpGroup::GovernanceApprovals),
    ("ui", HelpGroup::GovernanceApprovals),
    ("feedback", HelpGroup::GovernanceApprovals),
    // Rules, Policy & Verification
    ("rules", HelpGroup::RulesPolicyVerification),
    ("policy", HelpGroup::RulesPolicyVerification),
    ("ci-check", HelpGroup::RulesPolicyVerification),
    ("scip", HelpGroup::RulesPolicyVerification),
    ("critic", HelpGroup::RulesPolicyVerification),
    ("export-rule", HelpGroup::RulesPolicyVerification),
    ("synthesize-rule", HelpGroup::RulesPolicyVerification),
    ("eval", HelpGroup::RulesPolicyVerification),
    // Setup & Workspace Tools
    ("init", HelpGroup::SetupWorkspaceTools),
    ("calibrate", HelpGroup::SetupWorkspaceTools),
    ("upgrade", HelpGroup::SetupWorkspaceTools),
    ("toolchain", HelpGroup::SetupWorkspaceTools),
    ("devcontainer", HelpGroup::SetupWorkspaceTools),
    ("spec", HelpGroup::SetupWorkspaceTools),
    ("bootstrap", HelpGroup::SetupWorkspaceTools),
    // Daemon, Maintenance & Sync
    ("service", HelpGroup::DaemonMaintenanceSync),
    ("serve", HelpGroup::DaemonMaintenanceSync),
    ("gc", HelpGroup::DaemonMaintenanceSync),
    ("orchestrate", HelpGroup::DaemonMaintenanceSync),
    ("relay", HelpGroup::DaemonMaintenanceSync),
    ("sync", HelpGroup::DaemonMaintenanceSync),
];

/// Return `true` when raw CLI arguments request top-level `cortex` help (`cortex --help`,
/// `cortex -h`, `cortex help`, or top-level flags paired with `-h`/`--help`), and `false` for
/// subcommand help (`cortex doctor --help`, `cortex help doctor`, `cortex help --help`).
fn token_requests_short_help(tok: &str) -> bool {
    tok == "-h"
        || (tok.starts_with('-')
            && !tok.starts_with("--")
            && tok.len() > 1
            && tok[1..].bytes().all(|b| b.is_ascii_alphanumeric())
            && tok[1..].contains('h'))
}

pub fn is_root_help_invocation<I, T>(args: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.into().to_string_lossy().into_owned())
        .collect();
    if raw.is_empty() {
        return false;
    }
    let mut saw_help_before_subcmd = false;
    let mut saw_any_help_flag = false;
    let mut non_flags: Vec<&str> = Vec::new();
    let mut has_args_after_double_dash = false;
    for (idx, tok) in raw.iter().enumerate() {
        if tok == "--" {
            has_args_after_double_dash = idx + 1 < raw.len();
            break;
        }
        if tok == "--help" || token_requests_short_help(tok) {
            saw_any_help_flag = true;
            if non_flags.is_empty() {
                saw_help_before_subcmd = true;
            }
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        non_flags.push(tok.as_str());
    }
    if saw_help_before_subcmd {
        return true;
    }
    non_flags.as_slice() == ["help"] && !saw_any_help_flag && !has_args_after_double_dash
}

fn render_root_options(cmd: &Command, out: &mut String, mode: &OutputMode) {
    let mut rows: Vec<(String, String)> = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        let mut label = String::new();
        if let Some(s) = arg.get_short() {
            let _ = write!(label, "-{s}");
            if arg.get_long().is_some() {
                label.push_str(", ");
            }
        } else {
            label.push_str("    ");
        }
        if let Some(l) = arg.get_long() {
            let _ = write!(label, "--{l}");
        }
        let help = arg
            .get_help()
            .map(ToString::to_string)
            .unwrap_or_default();
        rows.push((label, help));
    }
    rows.push(("-h, --help".to_string(), "Print help".to_string()));

    let pad = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(10).max(16);
    let wrap_width = mode.width.saturating_sub(pad + 4).max(36);
    let _ = writeln!(out, "{}:", mode.section_header("Options"));
    for (label, help) in rows {
        if help.is_empty() {
            let _ = writeln!(out, "  {label}");
        } else {
            let wrapped = crate::fmt::wrap_prose(&help, wrap_width, "");
            if let Some((first, rest)) = wrapped.split_first() {
                let _ = writeln!(out, "  {label:<pad$}  {first}");
                for cont in rest {
                    let _ = writeln!(out, "  {:<pad$}  {cont}", "");
                }
            }
        }
    }
}

/// Render the grouped 5-section root `cortex --help` output dynamically from
/// `Cli::command().get_subcommands()`.
pub fn render_grouped_root_help(mode: &OutputMode) -> String {
    let cmd = Cli::command();
    let mut out = String::new();
    if let Some(about) = cmd.get_about() {
        let _ = writeln!(out, "{about}\n");
    }
    let _ = writeln!(
        out,
        "{}: {} [OPTIONS] [COMMAND]\n",
        mode.section_header("Usage"),
        mode.bold("cortex")
    );
    render_root_options(&cmd, &mut out, mode);

    let sub_abouts: BTreeMap<String, String> = cmd
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        .map(|s| {
            let about = s
                .get_about()
                .map(|a| a.to_string().replace('\n', " "))
                .unwrap_or_default();
            (s.get_name().to_string(), about)
        })
        .collect();

    let name_col = sub_abouts
        .keys()
        .map(String::len)
        .max()
        .unwrap_or(16)
        .max(16);
    let wrap_width = mode.width.saturating_sub(name_col + 4).max(36);

    let mut assigned = BTreeSet::new();
    for group in HelpGroup::ALL {
        let entries: Vec<(&str, &str)> = SUBCOMMAND_HELP_GROUPS
            .iter()
            .filter(|(_, g)| *g == group)
            .filter_map(|(name, _)| {
                sub_abouts.get(*name).map(|about| {
                    assigned.insert(*name);
                    (*name, about.as_str())
                })
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{}:", mode.section_header(group.title()));
        for (name, about) in entries {
            let wrapped = crate::fmt::wrap_prose(about, wrap_width, "");
            if let Some((first, rest)) = wrapped.split_first() {
                let _ = writeln!(out, "  {name:<name_col$}  {first}");
                for cont in rest {
                    let _ = writeln!(out, "  {:<name_col$}  {cont}", "");
                }
            } else {
                let _ = writeln!(out, "  {name}");
            }
        }
    }

    // Defensive fallback: if any visible subcommand were ever missing from the table, still render it.
    let unassigned: Vec<(&str, &str)> = sub_abouts
        .iter()
        .filter(|(name, _)| !assigned.contains(name.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if !unassigned.is_empty() {
        let _ = writeln!(out, "\n{}:", mode.section_header("Other Commands"));
        for (name, about) in unassigned {
            let _ = writeln!(out, "  {name:<name_col$}  {about}");
        }
    }

    let _ = writeln!(
        out,
        "\nRun '{}' for command-specific options.",
        mode.bold("cortex <command> --help")
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BANNED_TRACKING_TOKENS: &[&str] = &[
        "(D12",
        "(D13",
        "(`D12`",
        "(`D13`",
        "(`P2-A`)",
        "(`P1-4`)",
        "(`EP-04`)",
        "(`EXO-V33-03`",
        "(`DC-6`)",
        "(`GAP-01`",
        "(`GAP-05`)",
        "(`F9`",
        "(`D10`)",
        "(`ADR-00",
        "ADR-2026",
        "Sprint ",
    ];

    #[test]
    fn subcommand_help_groups_exact_ci_parity_with_clap() {
        let root = Cli::command();
        let visible_clap: BTreeSet<String> = root
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name().to_string())
            .collect();
        let hidden_clap: BTreeSet<String> = root
            .get_subcommands()
            .filter(|s| s.is_hide_set())
            .map(|s| s.get_name().to_string())
            .collect();

        let mut seen = BTreeSet::new();
        for (name, _) in SUBCOMMAND_HELP_GROUPS {
            assert!(
                seen.insert((*name).to_string()),
                "duplicate entry `{name}` in SUBCOMMAND_HELP_GROUPS"
            );
            assert!(
                !hidden_clap.contains(*name),
                "hidden subcommand `{name}` must not appear in SUBCOMMAND_HELP_GROUPS"
            );
            assert!(
                visible_clap.contains(*name),
                "stale entry `{name}` in SUBCOMMAND_HELP_GROUPS does not exist on Cli::command()"
            );
        }
        assert_eq!(
            seen, visible_clap,
            "every visible Cli::command() subcommand must be classified in SUBCOMMAND_HELP_GROUPS"
        );

        let rendered = render_grouped_root_help(&OutputMode::plain());
        assert!(
            !rendered.contains('\x1b'),
            "plain grouped help must contain zero ANSI escape codes"
        );
        for group in HelpGroup::ALL {
            assert!(
                rendered.contains(group.title()),
                "grouped help missing section heading `{}`",
                group.title()
            );
        }
        for name in &visible_clap {
            assert!(
                rendered.contains(&format!("  {name}")),
                "grouped help missing visible subcommand `{name}`"
            );
        }
        for hidden in &hidden_clap {
            assert!(
                !rendered.contains(&format!("  {hidden} ")),
                "grouped help leaked hidden subcommand `{hidden}`"
            );
        }
        assert!(
            !rendered.contains("Other Commands:"),
            "grouped help must not fall back to Other Commands"
        );
    }

    fn walk_help_docstrings(cmd: &Command, path: &str) {
        if let Some(about) = cmd.get_about().map(ToString::to_string) {
            for tok in BANNED_TRACKING_TOKENS {
                assert!(
                    !about.contains(tok),
                    "command `{path}` help summary contains banned internal tracking token `{tok}`: {about}"
                );
            }
        }
        for arg in cmd.get_arguments() {
            if let Some(help) = arg.get_help().map(ToString::to_string) {
                for tok in BANNED_TRACKING_TOKENS {
                    assert!(
                        !help.contains(tok),
                        "arg `{}` on `{path}` help contains banned internal tracking token `{tok}`: {help}",
                        arg.get_id()
                    );
                }
            }
        }
        for sub in cmd.get_subcommands() {
            if sub.get_name() == "help" {
                continue;
            }
            let child_path = format!("{path} {}", sub.get_name());
            walk_help_docstrings(sub, &child_path);
        }
    }

    #[test]
    fn clap_help_docstrings_have_zero_internal_tracking_codes() {
        let root = Cli::command();
        walk_help_docstrings(&root, "cortex");
    }

    #[test]
    fn root_help_invocation_detection_handles_root_and_subcommands() {
        assert!(is_root_help_invocation(["cortex", "--help"]));
        assert!(is_root_help_invocation(["cortex", "-h"]));
        assert!(is_root_help_invocation(["cortex", "help"]));
        assert!(is_root_help_invocation(["cortex", "--version", "--help"]));
        assert!(is_root_help_invocation(["cortex", "-Vh"]));
        assert!(is_root_help_invocation(["cortex", "--help", "doctor"]));
        assert!(!is_root_help_invocation(["cortex"]));
        assert!(!is_root_help_invocation(["cortex", "doctor", "--help"]));
        assert!(!is_root_help_invocation(["cortex", "help", "doctor"]));
        assert!(!is_root_help_invocation(["cortex", "help", "--", "doctor"]));
        assert!(!is_root_help_invocation(["cortex", "help", "--help"]));
        assert!(!is_root_help_invocation(["cortex", "adr", "review", "-h"]));
    }
}
