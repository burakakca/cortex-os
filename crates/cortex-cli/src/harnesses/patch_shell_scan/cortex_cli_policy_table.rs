//! Static Clap-derived `cortex` CLI allowlist/denylist tables and flag predicates (`ADR-0022`,
//! `ADR-0017` §4.2–4.3, `DF-317-02`).
//!
//! Extracted from `cortex_cli_policy.rs` so the declarative spec tables remain easy to audit
//! against `Cli::command()` in CI while keeping every module well below the modularity cap.

#![forbid(unsafe_code)]

/// Exact top-level boolean flags declared on `cli::Cli` (plus built-in `-h`/`--help`).
/// Zero value-taking global flags exist on `Cli` (`ADR-0022` §2.1, locked by CI Clap parity).
pub(crate) const TOP_LEVEL_ALLOWED_BOOL_FLAGS: &[&str] =
    &["-V", "--version", "--ast-grep", "--all", "-h", "--help"];

/// Conditional top-level `cortex` command groups requiring multi-level subcommand / flag
/// classification (`ADR-0022` §2.5, synchronized with `host_readonly/exec_and_tail.rs`).
pub(crate) const CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS: &[&str] =
    &["adr", "rules", "scip", "critic", "spec", "audit", "stats"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PositionalPolicy {
    None,
    MaxOne,
    MaxOneWorkspaceConfined,
    UnboundedIdent,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadOnlyCliSpec {
    pub(crate) path: &'static [&'static str],
    pub(crate) allowed_bool_flags: &'static [&'static str],
    pub(crate) allowed_value_flags: &'static [&'static str],
    pub(crate) positional: PositionalPolicy,
    pub(crate) disallow_pre_flags: bool,
}

const fn ro(
    path: &'static [&'static str],
    allowed_bool_flags: &'static [&'static str],
    allowed_value_flags: &'static [&'static str],
    positional: PositionalPolicy,
    disallow_pre_flags: bool,
) -> ReadOnlyCliSpec {
    ReadOnlyCliSpec {
        path,
        allowed_bool_flags,
        allowed_value_flags,
        positional,
        disallow_pre_flags,
    }
}

const JSON_HELP: &[&str] = &["--json", "-h", "--help"];

/// Exhaustive allowlist of verified `ReadOnlySafe` `cortex` subcommands and their per-command
/// flag & positional contracts (`ADR-0022` §1–§2, `DF-317-02`).
pub(crate) const READ_ONLY_SAFE_SPECS: &[ReadOnlyCliSpec] = &[
    ro(
        &["help"],
        &["-h", "--help", "--all"],
        &[],
        PositionalPolicy::UnboundedIdent,
        false,
    ),
    ro(
        &["doctor"],
        &["--json", "--verbose", "-h", "--help"],
        &["--only"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["lint"],
        &[
            "--health",
            "--diff",
            "--strict",
            "--all",
            "--json",
            "-h",
            "--help",
        ],
        &["--only"],
        PositionalPolicy::None,
        false,
    ),
    ro(&["status"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(
        &["recall"],
        JSON_HELP,
        &["--namespace", "--token-budget", "--active-path"],
        PositionalPolicy::MaxOne,
        false,
    ),
    ro(
        &["ci-check"],
        &["--no-ignore", "--offline", "--json", "-h", "--help"],
        &[
            "--tier",
            "--base",
            "--head",
            "--head-tree",
            "--max-fanout-files",
            "--min-ast-nodes",
            "--min-normalized-tokens",
        ],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["adr", "new-id"],
        JSON_HELP,
        &["--template"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["adr", "lint"],
        JSON_HELP,
        &[],
        PositionalPolicy::MaxOneWorkspaceConfined,
        false,
    ),
    ro(
        &["adr", "audit"],
        JSON_HELP,
        &[],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["adr", "health"],
        &["--json", "--strict", "-h", "--help"],
        &[],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["rules", "lint"],
        JSON_HELP,
        &[],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["rules", "pack", "list"],
        &["--builtin", "--installed", "--json", "-h", "--help"],
        &[],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["rules", "pack", "verify"],
        &[
            "--require-signature",
            "--allow-unsigned",
            "--json",
            "-h",
            "--help",
        ],
        &["--builtin"],
        PositionalPolicy::MaxOneWorkspaceConfined,
        false,
    ),
    ro(
        &["stats", "quality"],
        &["--json", "--since-current-build", "-h", "--help"],
        &["--days"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["eval"],
        JSON_HELP,
        &["--embedder", "--suite"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["audit", "verify"],
        JSON_HELP,
        &[],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["audit", "revisions"],
        JSON_HELP,
        &["--entity-id", "--limit"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["critic"],
        JSON_HELP,
        &["--files", "--diff", "--candidates-json"],
        PositionalPolicy::None,
        false,
    ),
    ro(
        &["scip", "index"],
        &["--offline", "--force", "--json", "-h", "--help"],
        &[],
        PositionalPolicy::None,
        true,
    ),
];

/// Exhaustive set of `MutatingForbidden` Clap DFS leaf paths unconditionally denied in agent
/// shells, workflows, inline scripts, and PTY input (`ADR-0022` §1).
pub(crate) const MUTATING_FORBIDDEN_CLI_PATHS: &[&[&str]] = &[
    // Unconditional mutating top-level leaves (25)
    &["serve"],
    &["inbox"],
    &["upgrade"],
    &["hook-agy"],
    &["hook-gemini"],
    &["hook-claude"],
    &["hook-cursor"],
    &["hook-opencode"],
    &["hook-pi"],
    &["mcp-stdio"],
    &["init"],
    &["calibrate"],
    &["bootstrap"],
    &["decide"],
    &["approve"],
    &["reject"],
    &["tui"],
    &["ui"],
    &["gc"],
    &["consolidate"],
    &["export-rule"],
    &["feedback"],
    &["ingest-hook"],
    &["synthesize-rule"],
    &["orchestrate"],
    // All-forbidden nested subtrees (30)
    &["service", "install"],
    &["service", "uninstall"],
    &["service", "status"],
    &["service", "start"],
    &["service", "stop"],
    &["service", "restart"],
    &["grant", "approve"],
    &["grant", "add"],
    &["grant", "review"],
    &["grant", "list"],
    &["grant", "revoke"],
    &["grant", "prune"],
    &["grant", "reauth-session"],
    &["policy", "show"],
    &["policy", "verify"],
    &["policy", "reseal"],
    &["policy", "protect"],
    &["policy", "relax-default"],
    &["policy", "ci-block-tier2a"],
    &["policy", "external-host"],
    &["policy", "git-local-write"],
    &["policy", "sign"],
    &["spec", "to-adr"],
    &["devcontainer", "init"],
    &["relay", "serve"],
    &["sync", "push"],
    &["sync", "pull"],
    &["sync", "shred"],
    &["outbox", "list"],
    &["outbox", "resolve"],
    &["toolchain", "install"],
    // Mutating leaves inside conditional parents (19)
    &["adr", "new"],
    &["adr", "import"],
    &["adr", "stamp"],
    &["adr", "adopt"],
    &["adr", "revoke"],
    &["adr", "add"],
    &["adr", "update"],
    &["adr", "site"],
    &["adr", "veto"],
    &["adr", "supersede"],
    &["adr", "amend"],
    &["adr", "review"],
    &["adr", "conflict"],
    &["rules", "pack", "install"],
    &["rules", "pack", "uninstall"],
    &["rules", "pack", "sign"],
    &["stats", "tokens"],
    &["audit", "export"],
    &["scip", "ingest"],
];

/// Strict CLI flag predicate (`ADR-0022` §2.1): rejects standalone `"-"` and `"--"`, requiring an
/// ASCII alphanumeric character immediately after `"-"` or `"--"`.
pub(crate) fn is_cli_flag(tok: &str) -> bool {
    if tok.len() < 2 || !tok.starts_with('-') || tok == "--" {
        return false;
    }
    let after = tok.strip_prefix("--").unwrap_or(&tok[1..]);
    after
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
}

/// Synchronized predicate used by `host_readonly/exec_and_tail.rs` (`ADR-0022` §2.5).
pub(crate) fn is_forbidden_or_conditional_cortex_subcmd(sub_low: &str) -> bool {
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS.contains(&sub_low)
        || MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| p[0] == sub_low)
}

pub(super) fn find_ro_spec(path: &[&str]) -> Option<&'static ReadOnlyCliSpec> {
    READ_ONLY_SAFE_SPECS.iter().find(|s| s.path == path)
}

pub(super) fn has_ro_descendant_exact(prefix: &[&str]) -> bool {
    READ_ONLY_SAFE_SPECS
        .iter()
        .any(|s| s.path.len() > prefix.len() && s.path.starts_with(prefix))
}

pub(super) fn is_mutating_path_ci(parts: &[&str]) -> bool {
    MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| {
        p.len() == parts.len()
            && p.iter()
                .zip(parts.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}
