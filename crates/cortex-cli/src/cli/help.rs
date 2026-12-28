//! Dynamic two-tier root `cortex --help` renderer derived directly from
//! `Cli::command().get_subcommands()` and locked by an exhaustive CI parity test.
//!
//! - Default (`cortex --help`): renders the 10 everyday `Core Commands` plus a single footer
//!   pointing to `cortex --help --all`.
//! - Full (`cortex --help --all`): renders all 36 visible subcommands grouped into 5 sections.

#![forbid(unsafe_code)]

use crate::cli::Cli;
use crate::fmt::OutputMode;
use clap::{Command, CommandFactory};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;

/// Root `--help` presentation scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootHelpScope {
    /// Compact default `cortex --help` showing only `CORE_HELP_COMMANDS` + footer pointer.
    Core,
    /// Full 5-section `cortex --help --all` showing every visible subcommand.
    All,
}

/// Ordered everyday core commands shown in default `cortex --help`.
pub const CORE_HELP_COMMANDS: &[&str] = &[
    "init", "inbox", "approve", "decide", "adr", "lint", "ci-check", "doctor", "tui", "upgrade",
];

/// Top-level functional grouping for visible `cortex` subcommands in `cortex --help --all`.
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
    // Daemon, Maintenance & Sync
    ("service", HelpGroup::DaemonMaintenanceSync),
    ("serve", HelpGroup::DaemonMaintenanceSync),
    ("gc", HelpGroup::DaemonMaintenanceSync),
    ("orchestrate", HelpGroup::DaemonMaintenanceSync),
    ("relay", HelpGroup::DaemonMaintenanceSync),
    ("sync", HelpGroup::DaemonMaintenanceSync),
];

const ROOT_BOOL_FLAGS: &[&str] = &["-V", "--version", "--ast-grep", "--all"];

fn token_requests_short_help(tok: &str) -> bool {
    tok == "-h"
        || (tok.starts_with('-')
            && !tok.starts_with("--")
            && tok.len() > 1
            && tok[1..].bytes().all(|b| b.is_ascii_alphanumeric())
            && tok[1..].contains('h'))
}

fn is_valid_pre_help_flag(tok: &str) -> bool {
    ROOT_BOOL_FLAGS.contains(&tok)
        || (tok.starts_with('-')
            && !tok.starts_with("--")
            && tok.len() > 1
            && tok[1..].bytes().all(|b| b == b'V'))
}

/// Classify raw CLI arguments requesting top-level `cortex` help (`cortex --help`, `cortex -h`,
/// `cortex help`, `cortex --help --all`, `cortex --all --help`, `cortex help --all`, or top-level
/// flags paired with `-h`/`--help`/`help`), returning `None` for subcommand help (`cortex doctor
/// --help`, `cortex lint --all --help`, `cortex help doctor`, `cortex help --help`, `cortex help
/// --bogus`) or non-help invocations.
pub fn root_help_scope<I, T>(args: I) -> Option<RootHelpScope>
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
        return None;
    }
    let mut saw_help_before_subcmd = false;
    let mut saw_any_help_flag = false;
    let mut pre_flags: Vec<&str> = Vec::new();
    let mut post_flags: Vec<&str> = Vec::new();
    let mut non_flags: Vec<&str> = Vec::new();
    let mut saw_double_dash = false;
    let mut has_args_after_double_dash = false;
    for (idx, tok) in raw.iter().enumerate() {
        if tok == "--" {
            saw_double_dash = true;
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
            if non_flags.is_empty() {
                pre_flags.push(tok.as_str());
            } else {
                post_flags.push(tok.as_str());
            }
            continue;
        }
        non_flags.push(tok.as_str());
    }
    if saw_help_before_subcmd {
        return Some(if pre_flags.contains(&"--all") {
            RootHelpScope::All
        } else {
            RootHelpScope::Core
        });
    }
    if non_flags.as_slice() == ["help"] && !saw_any_help_flag && !has_args_after_double_dash {
        if post_flags.is_empty() && pre_flags.iter().all(|f| is_valid_pre_help_flag(f)) {
            return Some(if pre_flags.contains(&"--all") {
                RootHelpScope::All
            } else {
                RootHelpScope::Core
            });
        }
        if pre_flags.is_empty() && post_flags.as_slice() == ["--all"] && !saw_double_dash {
            return Some(RootHelpScope::All);
        }
    }
    None
}

/// Return `true` when raw CLI arguments request top-level `cortex` help (`Core` or `All`).
pub fn is_root_help_invocation<I, T>(args: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    root_help_scope(args).is_some()
}

/// Return `true` strictly for an exact `cortex help --all` invocation (with zero extra flags or
/// positional operands), allowing `main.rs` to route it cleanly without masking unknown flags.
pub fn is_help_all_subcommand<I, T>(args: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.into().to_string_lossy().into_owned())
        .collect();
    raw.len() == 2 && raw[0] == "help" && raw[1] == "--all"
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

fn render_help_header(cmd: &Command, out: &mut String, mode: &OutputMode) {
    if let Some(about) = cmd.get_about() {
        let _ = writeln!(out, "{about}\n");
    }
    let _ = writeln!(
        out,
        "{}: {} [OPTIONS] [COMMAND]\n",
        mode.section_header("Usage"),
        mode.bold("cortex")
    );
    render_root_options(cmd, out, mode);
}

fn collect_visible_subcommand_abouts(cmd: &Command) -> BTreeMap<String, String> {
    cmd.get_subcommands()
        .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        .map(|s| {
            let about = s
                .get_about()
                .map(|a| a.to_string().replace('\n', " "))
                .unwrap_or_default();
            (s.get_name().to_string(), about)
        })
        .collect()
}

fn render_command_rows(
    entries: &[(&str, &str)],
    name_col: usize,
    wrap_width: usize,
    out: &mut String,
) {
    for &(name, about) in entries {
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

/// Render the default compact root `cortex --help` output showing the 10 `Core Commands` plus a
/// single footer line pointing to `cortex --help --all`.
pub fn render_grouped_root_help(mode: &OutputMode) -> String {
    let cmd = Cli::command();
    let mut out = String::new();
    render_help_header(&cmd, &mut out, mode);

    let sub_abouts = collect_visible_subcommand_abouts(&cmd);
    let name_col = sub_abouts
        .keys()
        .map(String::len)
        .max()
        .unwrap_or(16)
        .max(16);
    let wrap_width = mode.width.saturating_sub(name_col + 4).max(36);

    let core_entries: Vec<(&str, &str)> = CORE_HELP_COMMANDS
        .iter()
        .filter_map(|&name| sub_abouts.get(name).map(|about| (name, about.as_str())))
        .collect();
    if !core_entries.is_empty() {
        let _ = writeln!(out, "\n{}:", mode.section_header("Core Commands"));
        render_command_rows(&core_entries, name_col, wrap_width, &mut out);
    }

    let advanced_count = sub_abouts.len().saturating_sub(core_entries.len());
    let _ = writeln!(
        out,
        "\n{advanced_count} advanced/team commands (relay, sync, orchestrate, policy, scip, ui, ...) — run {}.",
        mode.bold("cortex --help --all")
    );
    let _ = writeln!(
        out,
        "Run '{}' for command-specific options.",
        mode.bold("cortex <command> --help")
    );
    out
}

/// Render the full 5-section grouped `cortex --help --all` output dynamically from
/// `Cli::command().get_subcommands()`.
pub fn render_all_grouped_root_help(mode: &OutputMode) -> String {
    let cmd = Cli::command();
    let mut out = String::new();
    render_help_header(&cmd, &mut out, mode);

    let sub_abouts = collect_visible_subcommand_abouts(&cmd);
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
        render_command_rows(&entries, name_col, wrap_width, &mut out);
    }

    // Defensive fallback: if any visible subcommand were ever missing from the table, still render it.
    let unassigned: Vec<(&str, &str)> = sub_abouts
        .iter()
        .filter(|(name, _)| !assigned.contains(name.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if !unassigned.is_empty() {
        let _ = writeln!(out, "\n{}:", mode.section_header("Other Commands"));
        render_command_rows(&unassigned, name_col, wrap_width, &mut out);
    }

    let _ = writeln!(
        out,
        "\nRun '{}' for command-specific options.",
        mode.bold("cortex <command> --help")
    );
    out
}

/// Render root help according to `scope` (`Core` compact default vs. `All` full 5-section view).
pub fn render_root_help(mode: &OutputMode, scope: RootHelpScope) -> String {
    match scope {
        RootHelpScope::Core => render_grouped_root_help(mode),
        RootHelpScope::All => render_all_grouped_root_help(mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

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
    fn subcommand_help_groups_and_two_tier_root_help_exact_ci_parity_with_clap() {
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

        let mut core_seen = BTreeSet::new();
        for &core in CORE_HELP_COMMANDS {
            assert!(
                core_seen.insert(core.to_string()),
                "duplicate entry `{core}` in CORE_HELP_COMMANDS"
            );
            assert!(
                visible_clap.contains(core),
                "core command `{core}` must be a visible Cli::command() subcommand"
            );
        }
        assert_eq!(core_seen.len(), 10, "expected exactly 10 Core Commands");

        // 1. Default compact root help (`cortex --help`): 10 Core Commands + footer pointer.
        let compact = render_grouped_root_help(&OutputMode::plain());
        assert!(
            !compact.contains('\x1b'),
            "plain compact help must contain zero ANSI escape codes"
        );
        assert!(compact.contains("Core Commands:"));
        assert!(compact.contains("--all"));
        for &core in CORE_HELP_COMMANDS {
            assert!(
                compact.lines().any(|l| l.starts_with(&format!("  {core} "))),
                "compact help missing core command row `{core}`"
            );
        }
        let advanced_count = visible_clap.len() - core_seen.len();
        assert_eq!(advanced_count, 26);
        assert!(
            compact.contains(
                "26 advanced/team commands (relay, sync, orchestrate, policy, scip, ui, ...) — run cortex --help --all."
            ),
            "compact help missing expected footer line:\n{compact}"
        );
        for adv in visible_clap.difference(&core_seen) {
            assert!(
                !compact.lines().any(|l| l.starts_with(&format!("  {adv} "))),
                "compact help must not list advanced command row `{adv}`"
            );
        }
        for hidden in &hidden_clap {
            assert!(
                !compact
                    .lines()
                    .any(|l| l.starts_with(&format!("  {hidden} "))),
                "compact help leaked hidden subcommand `{hidden}`"
            );
        }

        // 2. Full 5-section help (`cortex --help --all`): all 36 visible commands.
        let full = render_all_grouped_root_help(&OutputMode::plain());
        assert!(
            !full.contains('\x1b'),
            "plain full help must contain zero ANSI escape codes"
        );
        for group in HelpGroup::ALL {
            assert!(
                full.contains(group.title()),
                "full grouped help missing section heading `{}`",
                group.title()
            );
        }
        for name in &visible_clap {
            assert!(
                full.lines().any(|l| l.starts_with(&format!("  {name} "))),
                "full grouped help missing visible subcommand `{name}`"
            );
        }
        for hidden in &hidden_clap {
            assert!(
                !full.lines().any(|l| l.starts_with(&format!("  {hidden} "))),
                "full grouped help leaked hidden subcommand `{hidden}`"
            );
        }
        assert!(
            !full.contains("Other Commands:"),
            "full grouped help must not fall back to Other Commands"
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
    fn root_help_invocation_detection_handles_two_tier_root_and_subcommands() {
        // Core scope
        for argv in [
            &["cortex", "--help"][..],
            &["cortex", "-h"][..],
            &["cortex", "help"][..],
            &["cortex", "--version", "--help"][..],
            &["cortex", "-Vh"][..],
            &["cortex", "--version", "help"][..],
            &["cortex", "-V", "help"][..],
            &["cortex", "--ast-grep", "help"][..],
            &["cortex", "--help", "doctor"][..],
            &["cortex", "--help", "doctor", "--all"][..],
            &["cortex", "--help", "--", "--all"][..],
        ] {
            assert_eq!(
                root_help_scope(argv),
                Some(RootHelpScope::Core),
                "expected Core root help for {argv:?}"
            );
            assert!(is_root_help_invocation(argv));
        }

        // All scope
        for argv in [
            &["cortex", "--help", "--all"][..],
            &["cortex", "--all", "--help"][..],
            &["cortex", "-h", "--all"][..],
            &["cortex", "--all", "-h"][..],
            &["cortex", "-Vh", "--all"][..],
            &["cortex", "--all", "help"][..],
            &["cortex", "--all", "-V", "help"][..],
            &["cortex", "help", "--all"][..],
        ] {
            assert_eq!(
                root_help_scope(argv),
                Some(RootHelpScope::All),
                "expected All root help for {argv:?}"
            );
            assert!(is_root_help_invocation(argv));
        }

        // Non-root / subcommand / invalid help forms
        for argv in [
            &["cortex"][..],
            &["cortex", "--all"][..],
            &["cortex", "doctor", "--help"][..],
            &["cortex", "lint", "--all", "--help"][..],
            &["cortex", "help", "doctor"][..],
            &["cortex", "help", "doctor", "--all"][..],
            &["cortex", "help", "--", "doctor"][..],
            &["cortex", "help", "--help"][..],
            &["cortex", "help", "--bogus"][..],
            &["cortex", "--all", "help", "--all"][..],
            &["cortex", "help", "--all", "--"][..],
            &["cortex", "adr", "review", "-h"][..],
        ] {
            assert_eq!(
                root_help_scope(argv),
                None,
                "expected None root help for {argv:?}"
            );
            assert!(!is_root_help_invocation(argv));
        }

        assert!(is_help_all_subcommand(["cortex", "help", "--all"]));
        assert!(!is_help_all_subcommand(["cortex", "--all", "help", "--all"]));
        assert!(!is_help_all_subcommand(["cortex", "help", "--bogus"]));
        assert!(!is_help_all_subcommand(["cortex", "help", "--all", "--"]));

        // Lock Clap's ErrorKind on `cortex help --all` so main.rs routing stays exact.
        let help_all_err = Cli::try_parse_from(["cortex", "help", "--all"])
            .expect_err("built-in help subcommand rejects --all");
        assert!(
            matches!(
                help_all_err.kind(),
                clap::error::ErrorKind::InvalidSubcommand | clap::error::ErrorKind::UnknownArgument
            ),
            "unexpected ErrorKind for `cortex help --all`: {:?}",
            help_all_err.kind()
        );
    }
}
