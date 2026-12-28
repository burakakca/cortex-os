//! `clap` command-line surface for `cortex` (`serve`, `recall`, `status`, `mcp-stdio`,
//! 5-harness + legacy hooks, `init`, `calibrate`, `decide`, `approve`, `adr`, `lint`, `inbox`,
//! `export-rule`, `rules`, `outbox`, `feedback`, `ingest-hook`, `eval`, `doctor`, `ci-check`,
//! `scip`, `critic`, `synthesize-rule`, `orchestrate`, `toolchain`, and hidden retired stubs).

#![forbid(unsafe_code)]

pub mod args_adr;
pub mod args_analysis;
pub mod args_daemon;
pub mod args_governance;
pub mod args_hooks;
pub mod args_policy;
pub mod args_rules;
pub mod args_upgrade;
pub mod help;
pub mod retired;

pub use args_adr::*;
pub use args_analysis::*;
pub use args_daemon::*;
pub use args_governance::*;
pub use args_hooks::*;
pub use args_policy::*;
pub use args_rules::*;
pub use args_upgrade::*;

use crate::runtime_init::CommandInitPolicy;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "cortex",
    version = env!("CARGO_PKG_VERSION"),
    about = "CORTEX-OS — Local guardrails, verified architectural memory, and a fast PR gate for AI coding agents",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print binary version and active quantization profile.
    #[arg(short = 'V', long = "version", global = false)]
    pub version: bool,

    /// Run in-process `ast-grep-core` smoke verification alongside `--version` (`DOC-02`).
    #[arg(long = "ast-grep", global = false)]
    pub ast_grep: bool,

    /// Show all commands (including advanced and team commands) when used with `--help`.
    #[arg(long = "all", global = false)]
    pub all: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the `0600` UDS memory & SCIP broker daemon (`launchd` / `systemd` socket activation).
    Serve(ServeArgs),
    /// Query hybrid `recall_context` over `0600` UDS (`<cortex_context_<nonce>>` XML output).
    Recall(RecallArgs),
    /// Inspect authenticated `cortex serve` daemon health and workspace status.
    Status(StatusArgs),
    /// Unified human-only review queue for pending HITL rules, grants, provisional ADRs, and shadow candidates.
    Inbox(InboxArgs),
    /// Stateless Tier 1 / Tier 2 PR governance gate (`< 120 MB` RSS, zero model/SQLite init).
    CiCheck(CiCheckArgs),
    /// Preflight environment, harness, MCP, policy-lock, grants, and ADR-health audit (`DOC-01..14`).
    Doctor(DoctorArgs),
    /// Unified read-only workspace linter for ADRs, AST rules, policy lockfile, ADR health, and local diffs.
    Lint(LintArgs),
    /// Non-destructive workspace template & additive SQLite upgrade (`--dry-run`, `--adopt`, `--rollback`).
    Upgrade(UpgradeArgs),
    /// Manage background `cortex serve` OS service (`launchd` / `systemd --user`).
    Service(ServiceArgs),
    /// Google Antigravity (`agy` CLI / IDE / 2.0) lifecycle hook bridge.
    #[command(hide = true)]
    HookAgy(HookAgyArgs),
    /// Legacy Enterprise/Vertex Gemini CLI (`gemini-legacy`) lifecycle hook bridge.
    #[command(name = "hook-gemini", hide = true)]
    HookGemini(HookGeminiArgs),
    /// Claude Code (`claude`) lifecycle hook bridge (`user-prompt-submit`, `pre-tool-use`, `stop`).
    #[command(name = "hook-claude", hide = true)]
    HookClaude(HookClaudeArgs),
    /// Cursor (`cursor`) lifecycle hook bridge (`session-start`, `before-prompt`, `before-read-file`, `before-shell`, `pre-tool-use`, `stop`).
    #[command(name = "hook-cursor", hide = true)]
    HookCursor(HookCursorArgs),
    /// OpenCode (`opencode`) lifecycle hook bridge (`pre-invocation`, `pre-tool-use`, `stop`).
    #[command(name = "hook-opencode", hide = true)]
    HookOpenCode(HookOpenCodeArgs),
    /// Pi Coding Agent (`pi`) lifecycle hook bridge (`before-agent`, `pre-tool-use`, `stop`).
    #[command(name = "hook-pi", hide = true)]
    HookPi(HookPiArgs),
    /// Zero-extra-RAM (`+0 MB`) stdio MCP Exocortex bridge to `cortex serve`.
    #[command(hide = true)]
    McpStdio(McpStdioArgs),
    /// Initialize repository workspace or zero-friction OSS contributor setup (`--contributor`).
    Init(InitArgs),
    /// Interactive or deterministic 12-dilemma constitution calibration (`_genesis/constitution.yaml`).
    Calibrate(CalibrateArgs),
    /// Retired duplicate command (use `cortex init --target <harness>`).
    #[command(hide = true)]
    Bootstrap(BootstrapArgs),
    /// Record a direct local human architectural decision (`HUMAN_VERIFIED`).
    Decide(DecideArgs),
    /// Approve a pending HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`).
    Approve(ApproveArgs),
    /// Reject a pending HITL mutation (`REJECTED`) after `/dev/tty` human PIN presence check.
    Reject(RejectArgs),
    /// Manage scoped human-approved Tier-2 access grants (`approve`, `add`, `review`, `list`, `revoke`, `prune`, `reauth-session`).
    Grant(GrantArgs),
    /// Manage repository path policy, lockfile verification, resealing, and ratchet co-signing (`policy.lock.json`).
    Policy(PolicyArgs),
    /// Architectural Decision Record (ADR) lifecycle, stamping, linting, and health commands.
    Adr(AdrArgs),
    /// Convert EARS Markdown specifications to `PROVISIONAL` ADRs (`cortex spec to-adr`).
    Spec(SpecArgs),
    /// Generate non-root SCIP devcontainer templates (`cortex devcontainer init`).
    Devcontainer(DevcontainerArgs),
    /// Interactive 6-tab terminal governance console and HITL approval TUI (`cortex tui`).
    Tui(TuiArgs),
    /// Loopback-only embedded web admin console with WebAuthn / TTY PIN (`cortex ui`).
    Ui(UiArgs),
    /// Read-only FinOps token telemetry and local hook/MCP quality summaries (`tokens`, `quality`).
    Stats(StatsArgs),
    /// Bounded 90-day event retention GC, SQLite `incremental_vacuum`, and FTS5 optimization.
    Gc(GcArgs),
    /// Self-hosted HTTP/1.1 `Cortex Relay` append-only event server.
    Relay(RelayArgs),
    /// Signed / E2EE logical event synchronization with a `Cortex Relay` (`push`, `pull`, `shred`).
    Sync(SyncArgs),
    /// Verify, export, or inspect revisions in tamper-evident `BLAKE3` hash-chained audit logs (`verify`, `export`, `revisions`).
    Audit(AuditArgs),
    /// Analyze duplicate decisions, expired review horizons, and stale candidates (`consolidate`).
    Consolidate(ConsolidateArgs),
    /// Export a `HUMAN_VERIFIED` rule or decision node to `.cortex/rules/<slug>.yml` or `docs/adr/<uid>.md`.
    #[command(name = "export-rule")]
    ExportRule(ExportRuleArgs),
    /// Statically lint `.cortex/rules/*.yml` and manage rule/ADR/critic packs (`cortex rules lint|pack`).
    Rules(RulesArgs),
    /// Inspect or resolve `outbox_queue` items (`cortex outbox list|resolve`).
    #[command(hide = true)]
    Outbox(OutboxArgs),
    /// Ingest dismissed/flagged SARIF `2.1.0` findings or direct rule feedback (`cortex feedback`).
    Feedback(FeedbackArgs),
    /// Route candidate utterances, `.jsonl` transcripts, or `.md` files through language-agnostic U-Gate v2.
    #[command(hide = true)]
    IngestHook(IngestHookArgs),
    /// Run quantitative `U-Gate` (`FP/FN <= 5%`) and `recall_context` (`MRR@5 >= 0.80`) benchmark gates.
    Eval(EvalArgs),
    /// Daemon-mediated secret-protected SCIP sandbox indexer & `cortex_code.sqlite` ingestor.
    Scip(ScipArgs),
    /// Tag-routed `.cortex-pack` critic (`<= 2` cartridges) with 3-hop `falsifiable_if` checks.
    Critic(CriticArgs),
    /// Blind dual-agent in-process `ast-grep-core` rule synthesis gate.
    #[command(name = "synthesize-rule")]
    SynthesizeRule(SynthesizeRuleArgs),
    /// Thin meta-harness over external `srt` / `container-use` isolation.
    Orchestrate(OrchestrateArgs),
    /// Install `SHA-256` pinned neural model artifacts (`toolchains.lock.json`).
    Toolchain(ToolchainArgs),
}

impl Commands {
    /// Enforce the 3-tier runtime capability policy (`ADR-0006` §2, `M2`):
    /// - `StatelessZeroDb`: strictly 0 `SqlitePool` opens AND 0 ML model loads (`ci-check`,
    ///   `synthesize-rule`, `doctor`, `calibrate`, `rules lint`, `rules pack list|verify|install|uninstall|sign`,
    ///   `toolchain`, `spec`, `devcontainer`, `service`, `serve --detach|--stop`,
    ///   `adr lint`/`audit`/`add`/`stamp --no-db`, hidden migration stubs `bootstrap`/`adr revoke`/`critic --synthesize-rule`,
    ///   and all tool/prompt/`--self-test` hooks).
    /// - `SqliteOnlyZeroModel`: SQLite read/write allowed, strictly 0 ML model loads (`upgrade`,
    ///   `inbox`, `grant`, `audit`, `stats`, `tui --snapshot|--json`,
    ///   `consolidate --show-shadow|--dismiss-shadow`, `adr site`, `adr conflict`, `adr veto`,
    ///   `adr review`, `adr supersede`, `adr amend`, `reject`, `gc`, `feedback`, `scip`, `critic`,
    ///   `sync push`, `mcp-stdio`).
    /// - `LazyStatefulAllowed`: full SQLite + lazy single-load neural embedding runtime (`serve`,
    ///   `eval`, `consolidate` other modes, `recall`, `status`, `export-rule`, `approve`,
    ///   `adr stamp|adopt`, `sync pull|shred`, `decide`, etc.).
    pub fn init_policy(&self) -> CommandInitPolicy {
        match self {
            Self::CiCheck(_)
            | Self::SynthesizeRule(_)
            | Self::Doctor(_)
            | Self::Lint(_)
            | Self::Policy(_)
            | Self::Toolchain(_)
            | Self::Spec(_)
            | Self::Devcontainer(_)
            | Self::Bootstrap(_) => CommandInitPolicy::StatelessZeroDb,
            Self::Critic(args) if args.synthesize_rule.is_some() => {
                CommandInitPolicy::StatelessZeroDb
            }
            Self::Calibrate(a) if a.db.is_some() && !a.personal => {
                CommandInitPolicy::LazyStatefulAllowed
            }
            Self::Calibrate(_) => CommandInitPolicy::StatelessZeroDb,
            Self::Upgrade(_)
            | Self::Inbox(_)
            | Self::Grant(_)
            | Self::Audit(_)
            | Self::Stats(_)
            | Self::McpStdio(_)
            | Self::Reject(_)
            | Self::Gc(_)
            | Self::Feedback(_)
            | Self::Scip(_)
            | Self::Critic(_) => CommandInitPolicy::SqliteOnlyZeroModel,
            Self::Sync(sync) => match &sync.action {
                SyncSubcommand::Push { .. } => CommandInitPolicy::SqliteOnlyZeroModel,
                SyncSubcommand::Pull { .. } | SyncSubcommand::Shred { .. } => {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            },
            Self::Service(svc) => match &svc.action {
                ServiceSubcommand::Install { .. }
                | ServiceSubcommand::Uninstall { .. }
                | ServiceSubcommand::Status { .. }
                | ServiceSubcommand::Start { .. }
                | ServiceSubcommand::Stop { .. }
                | ServiceSubcommand::Restart { .. } => CommandInitPolicy::StatelessZeroDb,
            },
            Self::Rules(rules) => match &rules.action {
                RulesSubcommand::Lint { .. }
                | RulesSubcommand::Pack {
                    action:
                        RulesPackSubcommand::List { .. }
                        | RulesPackSubcommand::Verify { .. }
                        | RulesPackSubcommand::Install { .. }
                        | RulesPackSubcommand::Uninstall { .. }
                        | RulesPackSubcommand::Sign { .. },
                } => CommandInitPolicy::StatelessZeroDb,
            },
            Self::Tui(args) if args.snapshot || args.json => CommandInitPolicy::SqliteOnlyZeroModel,
            Self::Consolidate(args)
                if args.show_shadow.is_some()
                    || !args.dismiss_shadow.is_empty()
                    || (args.all_shadow
                        && !args.stage
                        && args.stage_shadow.is_empty()
                        && args.threshold.is_none()) =>
            {
                CommandInitPolicy::SqliteOnlyZeroModel
            }
            Self::Adr(adr) => Self::adr_init_policy(&adr.action),
            Self::HookAgy(_)
            | Self::HookGemini(_)
            | Self::HookClaude(_)
            | Self::HookCursor(_)
            | Self::HookOpenCode(_)
            | Self::HookPi(_) => self.hook_init_policy(),
            Self::Serve(args) if args.detach || args.stop || args.replace || args.json => {
                CommandInitPolicy::StatelessZeroDb
            }
            Self::Serve(_)
            | Self::Recall(_)
            | Self::Status(_)
            | Self::Init(_)
            | Self::Decide(_)
            | Self::Approve(_)
            | Self::Tui(_)
            | Self::Ui(_)
            | Self::Relay(_)
            | Self::Consolidate(_)
            | Self::ExportRule(_)
            | Self::Outbox(_)
            | Self::IngestHook(_)
            | Self::Eval(_)
            | Self::Orchestrate(_) => CommandInitPolicy::LazyStatefulAllowed,
        }
    }

    fn adr_init_policy(action: &AdrSubcommand) -> CommandInitPolicy {
        match action {
            AdrSubcommand::Stamp { no_db: true, .. }
            | AdrSubcommand::Review {
                co_sign: true,
                db: None,
                ..
            }
            | AdrSubcommand::Supersede {
                file: Some(_),
                db: None,
                ..
            }
            | AdrSubcommand::Amend {
                file: Some(_),
                db: None,
                ..
            }
            | AdrSubcommand::Add { .. }
            | AdrSubcommand::New(_)
            | AdrSubcommand::Import(_)
            | AdrSubcommand::NewId { .. }
            | AdrSubcommand::Health { .. }
            | AdrSubcommand::Site { vanilla: true, .. }
            | AdrSubcommand::Lint { .. }
            | AdrSubcommand::Audit { .. }
            | AdrSubcommand::Revoke { .. } => CommandInitPolicy::StatelessZeroDb,
            AdrSubcommand::Site { .. }
            | AdrSubcommand::Conflict(_)
            | AdrSubcommand::Review { .. }
            | AdrSubcommand::Veto { .. }
            | AdrSubcommand::Supersede { .. }
            | AdrSubcommand::Amend { .. } => CommandInitPolicy::SqliteOnlyZeroModel,
            AdrSubcommand::Stamp { no_db: false, .. }
            | AdrSubcommand::Adopt { .. }
            | AdrSubcommand::Update { .. } => CommandInitPolicy::LazyStatefulAllowed,
        }
    }

    fn hook_init_policy(&self) -> CommandInitPolicy {
        let is_stateless = match self {
            Self::HookAgy(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(HookAgyEvent::PreToolUse | HookAgyEvent::PreInvocation)
                    )
            }
            Self::HookGemini(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(HookGeminiEvent::BeforeTool | HookGeminiEvent::BeforeAgent)
                    )
            }
            Self::HookClaude(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(HookClaudeEvent::PreToolUse | HookClaudeEvent::UserPromptSubmit)
                    )
            }
            Self::HookCursor(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(
                            HookCursorEvent::SessionStart
                                | HookCursorEvent::BeforePrompt
                                | HookCursorEvent::BeforeReadFile
                                | HookCursorEvent::BeforeShell
                                | HookCursorEvent::PreToolUse
                        )
                    )
            }
            Self::HookOpenCode(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(HookOpenCodeEvent::PreToolUse | HookOpenCodeEvent::PreInvocation)
                    )
            }
            Self::HookPi(a) => {
                a.self_test
                    || matches!(
                        a.event,
                        Some(HookPiEvent::PreToolUse | HookPiEvent::BeforeAgent)
                    )
            }
            _ => false,
        };
        if is_stateless {
            CommandInitPolicy::StatelessZeroDb
        } else {
            CommandInitPolicy::LazyStatefulAllowed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn subcommand_policies_gate_stateless_and_new_harnesses() {
        for stateless_cmd in [
            &["cortex", "ci-check", "--tier", "1", "--no-ignore"][..],
            &["cortex", "synthesize-rule", "--bundle", "bundle.json"][..],
            &["cortex", "doctor"][..],
            &["cortex", "hook-agy", "pre-tool-use"][..],
            &["cortex", "hook-cursor", "pre-tool-use"][..],
            &["cortex", "hook-opencode", "pre-invocation"][..],
            &["cortex", "hook-opencode", "pre-tool-use"][..],
            &["cortex", "hook-opencode", "--self-test"][..],
            &["cortex", "hook-pi", "before-agent"][..],
            &["cortex", "hook-pi", "pre-tool-use"][..],
            &["cortex", "hook-pi", "--self-test"][..],
            &["cortex", "adr", "stamp", "--staged", "--no-db"][..],
            &["cortex", "adr", "health"][..],
            &["cortex", "adr", "health", "--strict", "--json"][..],
            &["cortex", "rules", "lint"][..],
            &["cortex", "policy", "show"][..],
            &["cortex", "policy", "verify"][..],
            &["cortex", "policy", "reseal"][..],
            &[
                "cortex",
                "policy",
                "protect",
                "add",
                "migrations/**",
                "--tier",
                "2a",
            ][..],
            &[
                "cortex",
                "policy",
                "relax-default",
                "add",
                ".github/workflows/dev-*.yml",
            ][..],
            &["cortex", "policy", "ci-block-tier2a", "on"][..],
            &["cortex", "policy", "external-host", "hands-off"][..],
            &["cortex", "policy", "external-host", "readonly-allowed"][..],
            &["cortex", "policy", "external-host", "strict-grant-required"][..],
            &["cortex", "policy", "git-local-write", "workspace-allowed"][..],
            &["cortex", "policy", "git-local-write", "grant-required"][..],
            &[
                "cortex",
                "policy",
                "sign",
                "--base",
                "HEAD",
                "--sign-key",
                "/tmp/k",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(stateless_cmd).expect("parse stateless cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "expected StatelessZeroDb for {stateless_cmd:?}"
            );
        }

        for sqlite_only_cmd in [
            &["cortex", "mcp-stdio"][..],
            &["cortex", "grant", "list"][..],
            &["cortex", "grant", "approve", "GRQ-12345678", "--once"][..],
            &[
                "cortex",
                "grant",
                "add",
                "--path",
                "scripts/deploy.sh",
                "--mode",
                "write",
                "--ttl",
                "15m",
            ][..],
            &[
                "cortex",
                "grant",
                "add",
                "--path",
                "scripts/deploy.sh",
                "--mode",
                "write",
                "--permanent",
                "--review-days",
                "30",
                "--signer",
                "alice",
                "--sign-key",
                "/tmp/id_ed25519",
            ][..],
            &[
                "cortex",
                "grant",
                "review",
                "GRT-12345678",
                "--review-days",
                "45",
                "--signer",
                "alice",
            ][..],
            &["cortex", "grant", "revoke", "--all"][..],
            &["cortex", "grant", "prune"][..],
            &[
                "cortex",
                "adr",
                "conflict",
                "ADR-0001",
                "ADR-0002",
                "--declare",
                "--reason",
                "incompatible timeouts",
            ][..],
            &[
                "cortex",
                "adr",
                "conflict",
                "ADR-0001",
                "ADR-0002",
                "--resolve",
                "--reason",
                "reconciled",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(sqlite_only_cmd).expect("parse sqlite-only cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::SqliteOnlyZeroModel,
                "expected SqliteOnlyZeroModel for {sqlite_only_cmd:?}"
            );
        }
        assert!(
            Cli::try_parse_from([
                "cortex",
                "adr",
                "conflict",
                "ADR-0001",
                "ADR-0002",
                "--declare",
                "--resolve",
                "--reason",
                "both flags invalid",
            ])
            .is_err(),
            "--declare and --resolve must be mutually exclusive"
        );
        assert!(
            Cli::try_parse_from([
                "cortex",
                "adr",
                "conflict",
                "ADR-0001",
                "ADR-0002",
                "--reason",
                "missing mode",
            ])
            .is_err(),
            "one of --declare or --resolve must be required"
        );

        let boot = Cli::try_parse_from([
            "cortex",
            "bootstrap",
            "--target",
            "opencode",
            "--oss-contributor",
            "--profile",
            "lean",
        ])
        .expect("parse bootstrap opencode");
        if let Some(Commands::Bootstrap(b)) = boot.command {
            assert_eq!(b.target, Some(BootstrapTarget::OpenCode));
            assert!(b.oss_contributor);
            assert_eq!(b.profile, Some(BootstrapProfile::Lean));
        } else {
            panic!("expected Bootstrap subcommand");
        }

        let serve = Cli::try_parse_from(["cortex", "serve"]).unwrap();
        assert_eq!(
            serve.command.unwrap().init_policy(),
            CommandInitPolicy::LazyStatefulAllowed
        );
        for stateless_serve in [
            &["cortex", "serve", "--detach"][..],
            &["cortex", "serve", "--detach", "--replace", "--json"][..],
            &["cortex", "serve", "--stop"][..],
            &["cortex", "serve", "--stop", "--json"][..],
        ] {
            let parsed = Cli::try_parse_from(stateless_serve).unwrap();
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "expected StatelessZeroDb for {stateless_serve:?}"
            );
        }
    }

    #[test]
    fn bootstrap_pin_bin_supports_bare_auto_explicit_path_and_absent() {
        let bare = Cli::try_parse_from([
            "cortex",
            "bootstrap",
            "--target",
            "antigravity",
            "--pin-bin",
        ])
        .expect("parse bare --pin-bin");
        if let Some(Commands::Bootstrap(b)) = bare.command {
            assert_eq!(b.pin_bin, Some(PathBuf::from("auto")));
        } else {
            panic!("expected Bootstrap subcommand");
        }

        let explicit = Cli::try_parse_from([
            "cortex",
            "bootstrap",
            "--target",
            "antigravity",
            "--pin-bin",
            "/usr/local/bin/cortex",
        ])
        .expect("parse explicit --pin-bin");
        if let Some(Commands::Bootstrap(b)) = explicit.command {
            assert_eq!(b.pin_bin, Some(PathBuf::from("/usr/local/bin/cortex")));
        } else {
            panic!("expected Bootstrap subcommand");
        }

        let absent = Cli::try_parse_from(["cortex", "bootstrap", "--target", "antigravity"])
            .expect("parse absent --pin-bin");
        if let Some(Commands::Bootstrap(b)) = absent.command {
            assert_eq!(b.pin_bin, None);
        } else {
            panic!("expected Bootstrap subcommand");
        }
    }

    #[test]
    fn p1_subcommand_policies_and_flags_parse() {
        for stateless_cmd in [
            &["cortex", "adr", "lint"][..],
            &["cortex", "adr", "audit"][..],
            &["cortex", "spec", "to-adr", "spec.md", "--uid", "ADR-101"][..],
            &["cortex", "devcontainer", "init"][..],
        ] {
            let parsed = Cli::try_parse_from(stateless_cmd).expect("parse P1 stateless cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "expected StatelessZeroDb for {stateless_cmd:?}"
            );
        }

        for sqlite_only_cmd in [
            &["cortex", "tui", "--snapshot"][..],
            &["cortex", "stats", "tokens"][..],
            &["cortex", "reject", "mut-1", "--reason", "speculative"][..],
            &["cortex", "gc"][..],
            &["cortex", "feedback", "ADR-0001", "--useful"][..],
            &["cortex", "scip", "--direct"][..],
            &["cortex", "critic", "--diff", "HEAD"][..],
        ] {
            let parsed = Cli::try_parse_from(sqlite_only_cmd).expect("parse sqlite-only cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::SqliteOnlyZeroModel,
                "expected SqliteOnlyZeroModel for {sqlite_only_cmd:?}"
            );
        }

        for lazy_cmd in [
            &["cortex", "adr", "stamp", "--staged"][..],
            &["cortex", "adr", "stamp", "--staged", "--db", "/tmp/cortex.sqlite"][..],
            &["cortex", "ui", "--port", "0"][..],
        ] {
            let parsed = Cli::try_parse_from(lazy_cmd).expect("parse P1 lazy cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::LazyStatefulAllowed,
                "expected LazyStatefulAllowed for {lazy_cmd:?}"
            );
        }

        let recall = Cli::try_parse_from([
            "cortex",
            "recall",
            "auth",
            "--active-path",
            "crates/api/src/lib.rs",
        ])
        .expect("parse recall --active-path");
        if let Some(Commands::Recall(r)) = recall.command {
            assert_eq!(r.active_paths, vec!["crates/api/src/lib.rs".to_string()]);
        } else {
            panic!("expected Recall subcommand");
        }

        let orch = Cli::try_parse_from([
            "cortex",
            "orchestrate",
            "--runner",
            "srt",
            "--worktree",
            "--from-sarif",
            "in.sarif",
            "--cmd",
            "true",
        ])
        .expect("parse orchestrate --worktree --from-sarif");
        if let Some(Commands::Orchestrate(o)) = orch.command {
            assert!(o.worktree);
            assert_eq!(o.from_sarif, Some(PathBuf::from("in.sarif")));
        } else {
            panic!("expected Orchestrate subcommand");
        }
    }

    #[test]
    fn p2_subcommand_policies_and_flags_parse() {
        for stateless_pack_cmd in [
            &["cortex", "rules", "pack", "list"][..],
            &["cortex", "rules", "pack", "list", "--builtin", "--json"][..],
            &["cortex", "rules", "pack", "list", "--installed"][..],
            &["cortex", "rules", "pack", "verify", "pack.yml"][..],
            &[
                "cortex",
                "rules",
                "pack",
                "verify",
                "--builtin",
                "sql-injection-guard",
            ][..],
            &["cortex", "rules", "pack", "install", "pack.yml"][..],
            &[
                "cortex",
                "rules",
                "pack",
                "install",
                "--builtin",
                "sql-injection-guard",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "uninstall",
                "sql-injection-guard",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "sign",
                "pack.yml",
                "--signer",
                "alice",
                "--sign-key",
                "/tmp/id_ed25519",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(stateless_pack_cmd)
                .unwrap_or_else(|e| panic!("parse {stateless_pack_cmd:?}: {e}"));
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "expected StatelessZeroDb for {stateless_pack_cmd:?}"
            );
        }

        // `ADR-0025`: mutual exclusion & slug validation for `rules pack verify|install`.
        for invalid_pack_cmd in [
            &["cortex", "rules", "pack", "verify"][..],
            &[
                "cortex",
                "rules",
                "pack",
                "verify",
                "pack.yml",
                "--builtin",
                "sql-injection-guard",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "verify",
                "--builtin",
                "sql-injection-guard",
                "--require-signature",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "verify",
                "--builtin",
                "sql-injection-guard",
                "--allow-unsigned",
            ][..],
            &["cortex", "rules", "pack", "verify", "--builtin", "../evil"][..],
            &["cortex", "rules", "pack", "verify", "--builtin", "BAD_SLUG"][..],
            &["cortex", "rules", "pack", "install"][..],
            &[
                "cortex",
                "rules",
                "pack",
                "install",
                "pack.yml",
                "--builtin",
                "sql-injection-guard",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "install",
                "--builtin",
                "sql-injection-guard",
                "--require-signature",
            ][..],
            &[
                "cortex",
                "rules",
                "pack",
                "install",
                "--builtin",
                "sql-injection-guard",
                "--allow-unsigned",
            ][..],
            &["cortex", "rules", "pack", "install", "--builtin", "../evil"][..],
        ] {
            assert!(
                Cli::try_parse_from(invalid_pack_cmd).is_err(),
                "expected Clap error for {invalid_pack_cmd:?}"
            );
        }

        for sqlite_only_cmd in [
            &["cortex", "adr", "site", "--out", "portal"][..],
            &["cortex", "audit", "verify"][..],
            &["cortex", "audit", "export", "--out", "audit.jsonl"][..],
        ] {
            let parsed = Cli::try_parse_from(sqlite_only_cmd).expect("parse P2 sqlite-only cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::SqliteOnlyZeroModel,
                "expected SqliteOnlyZeroModel for {sqlite_only_cmd:?}"
            );
        }

        for lazy_cmd in [
            &["cortex", "relay", "serve", "--port", "7744"][..],
            &[
                "cortex",
                "sync",
                "pull",
                "--relay",
                "http://127.0.0.1:7744",
                "--project-id",
                "org/repo",
            ][..],
            &["cortex", "consolidate"][..],
        ] {
            let parsed = Cli::try_parse_from(lazy_cmd).expect("parse P2 lazy cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::LazyStatefulAllowed,
                "expected LazyStatefulAllowed for {lazy_cmd:?}"
            );
        }

        let boot = Cli::try_parse_from([
            "cortex",
            "bootstrap",
            "--target",
            "cursor",
            "--git-hooks",
            "--force-git-hooks",
        ])
        .expect("parse bootstrap --git-hooks");
        if let Some(Commands::Bootstrap(b)) = boot.command {
            assert!(b.git_hooks);
            assert!(b.force_git_hooks);
        } else {
            panic!("expected Bootstrap subcommand");
        }

        let orch = Cli::try_parse_from([
            "cortex",
            "orchestrate",
            "--runner",
            "srt",
            "--cmd",
            "true",
            "--resume",
            "trace-42",
            "--redact-secrets",
            "--allow-secret-env",
            "MY_SAFE_TOKEN",
        ])
        .expect("parse orchestrate P2 flags");
        if let Some(Commands::Orchestrate(o)) = orch.command {
            assert_eq!(o.resume.as_deref(), Some("trace-42"));
            assert!(o.redact_secrets);
            assert_eq!(o.allow_secret_env, vec!["MY_SAFE_TOKEN".to_string()]);
        } else {
            panic!("expected Orchestrate subcommand");
        }
    }

    #[test]
    fn adr0004_phase2_flags_and_subcommands_parse_with_init_policies() {
        for stateless_cmd in [
            &[
                "cortex",
                "calibrate",
                "--personal",
                "--cortex-home",
                "/tmp/ch",
                "--defaults",
            ][..],
            &["cortex", "calibrate", "--project", "--force", "--defaults"][..],
            &[
                "cortex",
                "adr",
                "supersede",
                "ADR-0001",
                "--by",
                "ADR-0002",
                "--file",
                "docs/adr/ADR-0002.md",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(stateless_cmd).expect("parse Phase 2 stateless cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "expected StatelessZeroDb for {stateless_cmd:?}"
            );
        }

        for sqlite_only_cmd in [
            &[
                "cortex",
                "adr",
                "veto",
                "--staged",
                "--signer",
                "sec",
                "--sign-key",
                "/tmp/sec_ed25519",
                "--reason",
                "missing threat model",
            ][..],
            &[
                "cortex",
                "reject",
                "HITL-1",
                "--reason",
                "too risky",
                "--signer",
                "sec",
                "--sig-file",
                "/tmp/veto.sig",
            ][..],
            &["cortex", "adr", "supersede", "ADR-0001", "--by", "ADR-0002"][..],
            &[
                "cortex",
                "adr",
                "supersede",
                "ADR-0001",
                "--by",
                "ADR-0002",
                "--file",
                "docs/adr/ADR-0002.md",
                "--db",
                "/tmp/cortex.sqlite",
            ][..],
            &[
                "cortex",
                "sync",
                "push",
                "--relay",
                "http://127.0.0.1:7744",
                "--project-id",
                "org/repo",
                "--signer",
                "sec",
                "--sign-key",
                "/tmp/sec_ed25519",
                "--veto",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(sqlite_only_cmd).expect("parse sqlite-only cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::SqliteOnlyZeroModel,
                "expected SqliteOnlyZeroModel for {sqlite_only_cmd:?}"
            );
        }

        for lazy_cmd in [
            &[
                "cortex",
                "decide",
                "--title",
                "ADR-0010",
                "--body",
                "Use Argon2id",
                "--signer",
                "alice",
                "--sign-key",
                "/tmp/alice_ed25519",
            ][..],
            &[
                "cortex",
                "sync",
                "shred",
                "--relay",
                "http://127.0.0.1:7744",
                "--project-id",
                "org/repo",
                "--key-id",
                "dek-1",
                "--uid",
                "ADR-0001",
                "--signer",
                "sec",
                "--sign-key",
                "/tmp/sec_ed25519",
                "--veto",
            ][..],
        ] {
            let parsed = Cli::try_parse_from(lazy_cmd).expect("parse Phase 2 lazy cmd");
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::LazyStatefulAllowed,
                "expected LazyStatefulAllowed for {lazy_cmd:?}"
            );
        }
    }

    #[test]
    fn df11_service_start_stop_restart_parse_with_stateless_policy() {
        for action in ["start", "stop", "restart"] {
            let parsed = Cli::try_parse_from([
                "cortex",
                "service",
                action,
                "--dry-run",
                "--cortex-home",
                "/tmp/ch",
                "--socket",
                "/tmp/ch/run/daemon.sock",
                "--json",
            ])
            .unwrap_or_else(|e| panic!("parse cortex service {action}: {e}"));
            let cmd = parsed.command.expect("command present");
            assert_eq!(cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
            match (action, cmd) {
                (
                    "start",
                    Commands::Service(ServiceArgs {
                        action:
                            ServiceSubcommand::Start {
                                dry_run,
                                cortex_home,
                                socket,
                                json,
                            },
                    }),
                )
                | (
                    "stop",
                    Commands::Service(ServiceArgs {
                        action:
                            ServiceSubcommand::Stop {
                                dry_run,
                                cortex_home,
                                socket,
                                json,
                            },
                    }),
                )
                | (
                    "restart",
                    Commands::Service(ServiceArgs {
                        action:
                            ServiceSubcommand::Restart {
                                dry_run,
                                cortex_home,
                                socket,
                                json,
                            },
                    }),
                ) => {
                    assert!(dry_run);
                    assert!(json);
                    assert_eq!(cortex_home, Some(PathBuf::from("/tmp/ch")));
                    assert_eq!(socket, Some(PathBuf::from("/tmp/ch/run/daemon.sock")));
                }
                _ => panic!("unexpected parsed command variant for `cortex service {action}`"),
            }
        }
    }

    #[test]
    fn wave2_eval_suite_and_stats_quality_cli_flags_parse() {
        let eval_cmd = Cli::try_parse_from([
            "cortex",
            "eval",
            "--suite",
            "recall-e2e",
            "--embedder",
            "deterministic",
            "--json",
        ])
        .expect("parse cortex eval --suite recall-e2e");
        match eval_cmd.command {
            Some(Commands::Eval(e)) => {
                assert_eq!(e.suite, crate::eval_quality::EvalSuiteFilter::RecallE2e);
                assert!(e.json);
            }
            _ => panic!("expected Eval subcommand"),
        }

        let stats_q = Cli::try_parse_from([
            "cortex",
            "stats",
            "quality",
            "--days",
            "14",
            "--metrics-file",
            "metrics.jsonl",
            "--since-current-build",
            "--json",
        ])
        .expect("parse cortex stats quality");
        let cmd = stats_q.command.expect("command present");
        assert_eq!(cmd.init_policy(), CommandInitPolicy::SqliteOnlyZeroModel);
        match cmd {
            Commands::Stats(StatsArgs {
                action:
                    StatsSubcommand::Quality {
                        days,
                        metrics_file,
                        since_current_build,
                        json,
                    },
            }) => {
                assert_eq!(days, 14);
                assert_eq!(metrics_file, Some(PathBuf::from("metrics.jsonl")));
                assert!(since_current_build);
                assert!(json);
            }
            _ => panic!("expected Stats Quality subcommand"),
        }
    }

    #[test]
    fn df314_15_calibrate_reset_axioms_and_db_parse_with_exact_init_policies() {
        let reset_stateless = Cli::try_parse_from([
            "cortex",
            "calibrate",
            "--project",
            "--force",
            "--reset-axioms",
            "--defaults",
        ])
        .expect("parse calibrate --reset-axioms");
        let cmd1 = reset_stateless.command.expect("command present");
        assert_eq!(cmd1.init_policy(), CommandInitPolicy::StatelessZeroDb);
        match cmd1 {
            Commands::Calibrate(a) => {
                assert!(a.project);
                assert!(a.force);
                assert!(a.reset_axioms);
                assert!(a.db.is_none());
            }
            _ => panic!("expected Calibrate"),
        }

        let with_db = Cli::try_parse_from([
            "cortex",
            "calibrate",
            "--reset-axioms",
            "--defaults",
            "--db",
            "/tmp/cortex.sqlite",
        ])
        .expect("parse calibrate --db");
        let cmd2 = with_db.command.expect("command present");
        assert_eq!(cmd2.init_policy(), CommandInitPolicy::LazyStatefulAllowed);
        match cmd2 {
            Commands::Calibrate(a) => {
                assert!(a.reset_axioms);
                assert_eq!(a.db, Some(PathBuf::from("/tmp/cortex.sqlite")));
            }
            _ => panic!("expected Calibrate"),
        }
    }

    #[test]
    fn adr0024_preset_and_personal_calibrate_cli_flags_and_policies() {
        let parsed_personal_db = Cli::try_parse_from([
            "cortex",
            "calibrate",
            "--personal",
            "--db",
            "/tmp/cortex.sqlite",
        ])
        .expect("parse calibrate --personal --db");
        assert_eq!(
            parsed_personal_db.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroDb,
            "calibrate --personal must remain StatelessZeroDb even if --db is supplied"
        );

        let parsed_preset = Cli::try_parse_from([
            "cortex",
            "init",
            "--template",
            "strict",
            "--preset",
            "systems-security",
            "--write-policy-lock",
        ])
        .expect("parse init --template --preset");
        if let Some(Commands::Init(init_args)) = parsed_preset.command {
            assert_eq!(init_args.template.as_deref(), Some("strict"));
            assert_eq!(
                init_args.preset,
                Some(ConstitutionPresetArg::SystemsSecurity)
            );
            assert!(init_args.write_policy_lock);
        } else {
            panic!("expected Init subcommand");
        }

        let parsed_personal_flags = Cli::try_parse_from([
            "cortex",
            "calibrate",
            "--personal",
            "--profile",
            "Staff Engineer",
            "--lang",
            "tr",
            "--no-preserve-english-terms",
            "--mastery",
            "Rust:STAFF",
            "--mastery",
            "SQLite",
            "--growth",
            "Formal Verification",
        ])
        .expect("parse calibrate --personal ZPD flags");
        if let Some(Commands::Calibrate(cal_args)) = parsed_personal_flags.command {
            assert!(cal_args.personal);
            assert_eq!(cal_args.profile.as_deref(), Some("Staff Engineer"));
            assert_eq!(cal_args.lang.as_deref(), Some("tr"));
            assert!(cal_args.no_preserve_english_terms);
            assert_eq!(cal_args.mastery, vec!["Rust:STAFF", "SQLite"]);
            assert_eq!(cal_args.growth, vec!["Formal Verification"]);
        } else {
            panic!("expected Calibrate subcommand");
        }
    }

    #[test]
    fn adr_amend_cli_init_policy_and_zero_aliases() {
        let file_only = Cli::try_parse_from([
            "cortex",
            "adr",
            "amend",
            "ADR-0001",
            "--by",
            "ADR-0002",
            "--file",
            "docs/adr/ADR-0002.md",
            "--reason",
            "narrow clause update",
        ])
        .expect("parse adr amend --file");
        assert_eq!(
            file_only.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroDb
        );

        let file_and_db = Cli::try_parse_from([
            "cortex",
            "adr",
            "amend",
            "ADR-0001",
            "--by",
            "ADR-0002",
            "--file",
            "docs/adr/ADR-0002.md",
            "--db",
            "/tmp/cortex.sqlite",
        ])
        .expect("parse adr amend --file --db");
        assert_eq!(
            file_and_db.command.unwrap().init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel
        );

        let db_only = Cli::try_parse_from(["cortex", "adr", "amend", "ADR-0001", "--by", "ADR-0002"])
            .expect("parse adr amend db-only");
        assert_eq!(
            db_only.command.unwrap().init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel
        );

        // Zero aliases permitted under `ADR-0022`.
        use clap::CommandFactory as _;
        let cmd = Cli::command();
        let adr_cmd = cmd.find_subcommand("adr").expect("adr subcommand");
        let amend_cmd = adr_cmd.find_subcommand("amend").expect("amend subcommand");
        assert_eq!(amend_cmd.get_all_aliases().count(), 0);
        for arg in amend_cmd.get_arguments() {
            assert_eq!(
                arg.get_all_aliases().map_or(0, |v| v.len()),
                0,
                "flag `{}` must not declare aliases",
                arg.get_id()
            );
        }
    }

    #[test]
    fn adr0026_orchestrate_agent_flag_parses_without_clap_aliases() {
        let omitted =
            Cli::try_parse_from(["cortex", "orchestrate", "--runner", "srt", "--cmd", "true"])
                .expect("parse orchestrate without --agent");
        match omitted.command {
            Some(Commands::Orchestrate(args)) => assert_eq!(args.agent, None),
            other => panic!("expected Orchestrate, got {other:?}"),
        }

        for raw_agent in [
            "agy",
            "antigravity",
            "claude",
            "claude-code",
            "codex",
            "opencode",
            "pi",
        ] {
            let parsed = Cli::try_parse_from([
                "cortex",
                "orchestrate",
                "--runner",
                "srt",
                "--agent",
                raw_agent,
                "--cmd",
                "true",
            ])
            .unwrap_or_else(|err| panic!("parse --agent {raw_agent}: {err}"));
            match parsed.command {
                Some(Commands::Orchestrate(args)) => {
                    assert_eq!(args.agent.as_deref(), Some(raw_agent));
                }
                other => panic!("expected Orchestrate, got {other:?}"),
            }
        }
    }

    #[test]
    fn adr0027_grant_allow_subagents_and_reauth_session_parse_with_sqlite_only_policy() {
        use clap::CommandFactory;

        let approve_cmd = Cli::try_parse_from([
            "cortex",
            "grant",
            "approve",
            "GRQ-12345678",
            "--ttl",
            "1h",
            "--allow-subagents",
        ])
        .expect("parse grant approve --allow-subagents");
        let cmd1 = approve_cmd.command.expect("command present");
        assert_eq!(cmd1.init_policy(), CommandInitPolicy::SqliteOnlyZeroModel);
        match cmd1 {
            Commands::Grant(GrantArgs {
                action:
                    GrantSubcommand::Approve {
                        request_id,
                        ttl,
                        allow_subagents,
                        ..
                    },
            }) => {
                assert_eq!(request_id, "GRQ-12345678");
                assert_eq!(ttl.as_deref(), Some("1h"));
                assert!(allow_subagents);
            }
            other => panic!("expected Grant Approve, got {other:?}"),
        }

        let add_cmd = Cli::try_parse_from([
            "cortex",
            "grant",
            "add",
            "--path",
            "docs/ref",
            "--mode",
            "read",
            "--ttl",
            "2h",
            "--allow-subagents",
        ])
        .expect("parse grant add --allow-subagents");
        let cmd2 = add_cmd.command.expect("command present");
        assert_eq!(cmd2.init_policy(), CommandInitPolicy::SqliteOnlyZeroModel);
        match cmd2 {
            Commands::Grant(GrantArgs {
                action:
                    GrantSubcommand::Add {
                        path,
                        mode,
                        ttl,
                        allow_subagents,
                        ..
                    },
            }) => {
                assert_eq!(path.as_deref(), Some("docs/ref"));
                assert_eq!(mode.as_deref(), Some("read"));
                assert_eq!(ttl.as_deref(), Some("2h"));
                assert!(allow_subagents);
            }
            other => panic!("expected Grant Add, got {other:?}"),
        }

        let reauth_mint = Cli::try_parse_from([
            "cortex",
            "grant",
            "reauth-session",
            "--pid",
            "4242",
            "--ttl",
            "4h",
            "--json",
        ])
        .expect("parse grant reauth-session --pid");
        let cmd3 = reauth_mint.command.expect("command present");
        assert_eq!(cmd3.init_policy(), CommandInitPolicy::SqliteOnlyZeroModel);
        match cmd3 {
            Commands::Grant(GrantArgs {
                action:
                    GrantSubcommand::ReauthSession {
                        pid,
                        ttl,
                        revoke,
                        revoke_all,
                        json,
                        ..
                    },
            }) => {
                assert_eq!(pid, Some(4242));
                assert_eq!(ttl.as_deref(), Some("4h"));
                assert_eq!(revoke, None);
                assert!(!revoke_all);
                assert!(json);
            }
            other => panic!("expected Grant ReauthSession, got {other:?}"),
        }

        let reauth_revoke = Cli::try_parse_from([
            "cortex",
            "grant",
            "reauth-session",
            "--revoke",
            "REAUTH-ABCD1234",
        ])
        .expect("parse grant reauth-session --revoke");
        assert_eq!(
            reauth_revoke.command.expect("cmd").init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel
        );

        let reauth_revoke_all =
            Cli::try_parse_from(["cortex", "grant", "reauth-session", "--revoke-all"])
                .expect("parse grant reauth-session --revoke-all");
        assert_eq!(
            reauth_revoke_all.command.expect("cmd").init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel
        );

        // Zero aliases on `reauth-session` subcommand/flags and on `--allow-subagents`.
        let root = Cli::command();
        let grant_cmd = root
            .get_subcommands()
            .find(|s| s.get_name() == "grant")
            .expect("grant subcommand");
        let reauth_cmd = grant_cmd
            .get_subcommands()
            .find(|s| s.get_name() == "reauth-session")
            .expect("reauth-session subcommand");
        assert!(reauth_cmd.get_all_aliases().next().is_none());
        for arg in reauth_cmd.get_arguments() {
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "reauth-session arg `{}` must not declare aliases",
                arg.get_id()
            );
        }
        for sub_name in ["approve", "add"] {
            let sub = grant_cmd
                .get_subcommands()
                .find(|s| s.get_name() == sub_name)
                .expect("grant approve/add subcommand");
            let flag = sub
                .get_arguments()
                .find(|a| a.get_long() == Some("allow-subagents"))
                .expect("--allow-subagents flag present");
            assert!(flag.get_all_aliases().is_none_or(|a| a.is_empty()));
        }
    }

    #[test]
    fn hidden_plumbing_commands_remain_callable_and_excluded_from_default_help() {
        use clap::CommandFactory;
        let root = Cli::command();
        let expected_hidden = [
            "bootstrap",
            "hook-agy",
            "hook-claude",
            "hook-cursor",
            "hook-gemini",
            "hook-opencode",
            "hook-pi",
            "ingest-hook",
            "mcp-stdio",
            "outbox",
        ];
        let mut actual_hidden: Vec<&str> = root
            .get_subcommands()
            .filter(|sub| sub.is_hide_set())
            .map(|sub| sub.get_name())
            .collect();
        actual_hidden.sort_unstable();
        assert_eq!(actual_hidden, expected_hidden);

        // Verify nested retired duplicate leaves are also hidden with zero aliases, and all 11
        // retained niche commands plus `serve`/`service` remain visible.
        let adr_revoke = root
            .find_subcommand("adr")
            .expect("adr")
            .find_subcommand("revoke")
            .expect("adr revoke");
        assert!(adr_revoke.is_hide_set(), "`adr revoke` must be hidden");
        assert!(adr_revoke.get_all_aliases().next().is_none());

        let critic_synth = root
            .find_subcommand("critic")
            .expect("critic")
            .get_arguments()
            .find(|a| a.get_long() == Some("synthesize-rule"))
            .expect("critic --synthesize-rule");
        assert!(critic_synth.is_hide_set(), "`critic --synthesize-rule` must be hidden");
        assert!(critic_synth.get_all_aliases().is_none_or(|a| a.is_empty()));

        for visible in [
            "init",
            "decide",
            "approve",
            "ci-check",
            "doctor",
            "serve",
            "service",
            "orchestrate",
            "relay",
            "sync",
            "eval",
            "gc",
            "spec",
            "devcontainer",
            "feedback",
            "toolchain",
            "critic",
            "export-rule",
        ] {
            let sub = root
                .get_subcommands()
                .find(|s| s.get_name() == visible)
                .unwrap_or_else(|| panic!("expected visible subcommand `{visible}`"));
            assert!(!sub.is_hide_set(), "subcommand `{visible}` must stay visible");
        }

        // Retired stubs must parse cleanly even when bare/partial and classify as `StatelessZeroDb`.
        for argv in [
            &["cortex", "bootstrap"][..],
            &["cortex", "bootstrap", "--target", "claude", "--json"][..],
            &["cortex", "adr", "revoke"][..],
            &["cortex", "adr", "revoke", "ADR-0001", "--reason", "retired"][..],
            &["cortex", "critic", "--synthesize-rule", "bundle.json"][..],
        ] {
            let parsed = Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("retired stub {argv:?} must parse cleanly: {e}"));
            assert_eq!(
                parsed.command.expect("cmd").init_policy(),
                CommandInitPolicy::StatelessZeroDb,
                "retired stub {argv:?} must be StatelessZeroDb"
            );
        }

        // Hidden plumbing commands must still parse normally when invoked by harnesses/scripts.
        for argv in [
            &["cortex", "hook-claude", "--self-test"][..],
            &["cortex", "hook-opencode", "--self-test"][..],
            &["cortex", "mcp-stdio"][..],
            &["cortex", "outbox", "list"][..],
            &["cortex", "ingest-hook", "--json"][..],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_ok(),
                "hidden plumbing command {argv:?} must parse cleanly"
            );
        }
    }

    #[test]
    fn consolidate_stage_shadow_flag_parses_multi_comma_repeated_without_aliases() {
        use clap::CommandFactory;

        for argv in [
            &["cortex", "consolidate", "--stage-shadow", "SHAD-1", "SHAD-2"][..],
            &["cortex", "consolidate", "--stage-shadow", "SHAD-1,SHAD-2"][..],
            &[
                "cortex",
                "consolidate",
                "--stage-shadow",
                "SHAD-1",
                "--stage-shadow",
                "SHAD-2",
            ][..],
            &["cortex", "consolidate", "--stage-shadow=SHAD-1,SHAD-2", "--json"][..],
        ] {
            let parsed = Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("expected parse success for {argv:?}: {e}"));
            let cmd = parsed.command.expect("command present");
            assert_eq!(cmd.init_policy(), CommandInitPolicy::LazyStatefulAllowed);
            match cmd {
                Commands::Consolidate(a) => {
                    assert_eq!(
                        a.stage_shadow,
                        vec!["SHAD-1".to_string(), "SHAD-2".to_string()],
                        "unexpected stage_shadow for {argv:?}"
                    );
                }
                other => panic!("expected Consolidate, got {other:?}"),
            }
        }

        let both = Cli::try_parse_from([
            "cortex",
            "consolidate",
            "--stage",
            "--stage-shadow",
            "SHAD-1",
            "--json",
        ])
        .expect("parse --stage + --stage-shadow");
        match both.command {
            Some(Commands::Consolidate(a)) => {
                assert!(a.stage);
                assert!(a.json);
                assert_eq!(a.stage_shadow, vec!["SHAD-1".to_string()]);
            }
            other => panic!("expected Consolidate, got {other:?}"),
        }

        assert!(
            Cli::try_parse_from(["cortex", "consolidate", "--stage-shadow"]).is_err(),
            "--stage-shadow without candidate IDs must fail Clap parse"
        );
        assert!(
            Cli::try_parse_from(["cortex", "consolidate", "--stage-shadow", "--json"]).is_err(),
            "--stage-shadow followed immediately by another flag must fail Clap parse"
        );

        // Empty or trailing-comma arguments must reach validation as empty elements rather than
        // silently collapsing to an empty Vec (dry-run).
        for (argv, expected) in [
            (
                &["cortex", "consolidate", "--stage-shadow", ""][..],
                vec!["".to_string()],
            ),
            (
                &["cortex", "consolidate", "--stage-shadow="][..],
                vec!["".to_string()],
            ),
            (
                &["cortex", "consolidate", "--stage-shadow", "SHAD-1,"][..],
                vec!["SHAD-1".to_string(), "".to_string()],
            ),
        ] {
            let parsed = Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("expected Clap parse for {argv:?}: {e}"));
            match parsed.command {
                Some(Commands::Consolidate(a)) => {
                    assert_eq!(a.stage_shadow, expected, "unexpected parse for {argv:?}");
                    assert!(
                        crate::commands::consolidate_cmd::validate_stage_shadow_ids(
                            &a.stage_shadow
                        )
                        .is_err(),
                        "empty element from {argv:?} must fail validation"
                    );
                }
                other => panic!("expected Consolidate, got {other:?}"),
            }
        }

        let root = Cli::command();
        let cons = root
            .get_subcommands()
            .find(|s| s.get_name() == "consolidate")
            .expect("consolidate subcommand");
        let flag = cons
            .get_arguments()
            .find(|a| a.get_long() == Some("stage-shadow"))
            .expect("--stage-shadow arg present");
        assert!(flag.get_action().takes_values());
        assert!(flag.get_all_aliases().is_none_or(|a| a.is_empty()));

        // Verify `--all-shadow`, `--show-shadow`, and `--dismiss-shadow` parsing, conflicts,
        // zero aliases (`ADR-0022`), and `CommandInitPolicy`.
        for flag_name in ["all-shadow", "show-shadow", "dismiss-shadow"] {
            let arg = cons
                .get_arguments()
                .find(|a| a.get_long() == Some(flag_name))
                .unwrap_or_else(|| panic!("--{flag_name} arg present"));
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "--{flag_name} must declare zero aliases"
            );
        }

        let show_parsed = Cli::try_parse_from(["cortex", "consolidate", "--show-shadow", "SHAD-1"])
            .expect("parse --show-shadow");
        let show_cmd = show_parsed.command.expect("command present");
        assert_eq!(
            show_cmd.init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel,
            "--show-shadow must remain strictly SqliteOnlyZeroModel"
        );
        for conflicting in [
            &["cortex", "consolidate", "--show-shadow", "SHAD-1", "--stage"][..],
            &["cortex", "consolidate", "--show-shadow", "SHAD-1", "--stage-shadow", "SHAD-2"][..],
            &["cortex", "consolidate", "--show-shadow", "SHAD-1", "--all-shadow"][..],
            &["cortex", "consolidate", "--show-shadow", "SHAD-1", "--threshold", "0.9"][..],
            &["cortex", "consolidate", "--show-shadow", "SHAD-1", "--dismiss-shadow", "SHAD-2"][..],
            &["cortex", "consolidate", "--stage-shadow", "SHAD-1", "--dismiss-shadow", "SHAD-2"][..],
            &["cortex", "consolidate", "--dismiss-shadow", "SHAD-1", "--stage"][..],
            &["cortex", "consolidate", "--dismiss-shadow", "SHAD-1", "--all-shadow"][..],
            &["cortex", "consolidate", "--dismiss-shadow", "SHAD-1", "--threshold", "0.9"][..],
        ] {
            assert!(
                Cli::try_parse_from(conflicting).is_err(),
                "conflicting flags must fail Clap parse: {conflicting:?}"
            );
        }

        let dismiss_parsed = Cli::try_parse_from([
            "cortex",
            "consolidate",
            "--dismiss-shadow",
            "SHAD-1,SHAD-2",
        ])
        .expect("parse --dismiss-shadow");
        let dismiss_cmd = dismiss_parsed.command.expect("command present");
        assert_eq!(
            dismiss_cmd.init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel,
            "--dismiss-shadow must remain strictly SqliteOnlyZeroModel"
        );
        match dismiss_cmd {
            Commands::Consolidate(a) => {
                assert!(!a.all_shadow);
                assert_eq!(a.dismiss_shadow, vec!["SHAD-1".to_string(), "SHAD-2".to_string()]);
            }
            other => panic!("expected Consolidate, got {other:?}"),
        }
    }

    #[test]
    fn adr_review_cli_parses_all_modes_enforces_mutual_exclusion_and_init_policy() {
        // `--co-sign` without `--db` MUST remain strictly `StatelessZeroDb`.
        let cosign_stateless = Cli::try_parse_from([
            "cortex",
            "adr",
            "review",
            "ADR-0005",
            "--co-sign",
            "--signer",
            "bob",
            "--sign-key",
            "/tmp/bob_ed25519",
        ])
        .expect("parse stateless --co-sign");
        assert_eq!(
            cosign_stateless.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroDb
        );

        // `--co-sign` WITH `--db` upgrades to `SqliteOnlyZeroModel`.
        let cosign_with_db = Cli::try_parse_from([
            "cortex",
            "adr",
            "review",
            "ADR-0005",
            "--co-sign",
            "--signer",
            "bob",
            "--sign-key",
            "/tmp/bob_ed25519",
            "--db",
            "/tmp/cortex.sqlite",
        ])
        .expect("parse stateful --co-sign --db");
        assert_eq!(
            cosign_with_db.command.unwrap().init_policy(),
            CommandInitPolicy::SqliteOnlyZeroModel
        );

        // All other modes use `SqliteOnlyZeroModel` (zero ML model load).
        for argv in [
            &["cortex", "adr", "review", "ADR-0005", "--reaffirm"][..],
            &[
                "cortex",
                "adr",
                "review",
                "ADR-0005",
                "--contest",
                "--reason",
                "drift observed",
            ][..],
            &["cortex", "adr", "review", "ADR-0005", "--resolve-contest"][..],
            &[
                "cortex",
                "adr",
                "review",
                "ADR-0005",
                "--deprecate",
                "--kind",
                "superseded_by_evolution",
                "--superseded-by",
                "ADR-0006",
                "--reason",
                "replaced",
            ][..],
            &["cortex", "adr", "review", "--import-ledger"][..],
        ] {
            let parsed = Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("parse {argv:?}: {e}"));
            assert_eq!(
                parsed.command.unwrap().init_policy(),
                CommandInitPolicy::SqliteOnlyZeroModel,
                "expected SqliteOnlyZeroModel for {argv:?}"
            );
        }

        // Missing mode or conflicting modes MUST fail Clap parsing (`ArgGroup` required + exclusive).
        for bad in [
            &["cortex", "adr", "review", "ADR-0005"][..],
            &[
                "cortex",
                "adr",
                "review",
                "ADR-0005",
                "--reaffirm",
                "--contest",
            ][..],
            &[
                "cortex",
                "adr",
                "review",
                "ADR-0005",
                "--reaffirm",
                "--deprecate",
            ][..],
            &[
                "cortex",
                "adr",
                "review",
                "ADR-0005",
                "--co-sign",
                "--import-ledger",
            ][..],
        ] {
            assert!(
                Cli::try_parse_from(bad).is_err(),
                "expected Clap parse failure for {bad:?}"
            );
        }

        // `ADR-20261225-3CBE7C`: `--no-db` and `--db` on `adr stamp` are mutually exclusive in both orders.
        for bad_stamp in [
            &["cortex", "adr", "stamp", "--staged", "--no-db", "--db", "/tmp/cortex.sqlite"][..],
            &["cortex", "adr", "stamp", "--staged", "--db", "/tmp/cortex.sqlite", "--no-db"][..],
        ] {
            assert!(
                Cli::try_parse_from(bad_stamp).is_err(),
                "expected Clap parse failure for conflicting flags {bad_stamp:?}"
            );
        }
    }

    #[test]
    fn json_flag_parses_without_aliases_on_adr_stamp_calibrate_and_bootstrap() {
        use clap::CommandFactory;

        let stamp = Cli::try_parse_from(["cortex", "adr", "stamp", "--staged", "--no-db", "--json"])
            .expect("parse adr stamp --json");
        let stamp_cmd = stamp.command.expect("stamp cmd");
        assert_eq!(stamp_cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
        match stamp_cmd {
            Commands::Adr(AdrArgs {
                action: AdrSubcommand::Stamp { json, no_db, staged, .. },
            }) => {
                assert!(json && no_db && staged);
            }
            other => panic!("expected Adr Stamp, got {other:?}"),
        }

        let cal = Cli::try_parse_from(["cortex", "calibrate", "--personal", "--defaults", "--json"])
            .expect("parse calibrate --json");
        let cal_cmd = cal.command.expect("calibrate cmd");
        assert_eq!(cal_cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
        match cal_cmd {
            Commands::Calibrate(a) => {
                assert!(a.json && a.personal && a.defaults);
            }
            other => panic!("expected Calibrate, got {other:?}"),
        }

        let boot = Cli::try_parse_from(["cortex", "bootstrap", "--target", "claude", "--json"])
            .expect("parse bootstrap --json");
        let boot_cmd = boot.command.expect("bootstrap cmd");
        assert_eq!(boot_cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
        match boot_cmd {
            Commands::Bootstrap(a) => assert!(a.json),
            other => panic!("expected Bootstrap, got {other:?}"),
        }

        // Verify `--json` exposes zero short flags and zero Clap aliases (`ADR-0022`).
        let root = Cli::command();
        let adr_stamp = root
            .find_subcommand("adr")
            .expect("adr")
            .find_subcommand("stamp")
            .expect("stamp");
        let calibrate = root.find_subcommand("calibrate").expect("calibrate");
        let bootstrap = root.find_subcommand("bootstrap").expect("bootstrap");
        for cmd in [adr_stamp, calibrate, bootstrap] {
            let arg = cmd
                .get_arguments()
                .find(|a| a.get_long() == Some("json"))
                .unwrap_or_else(|| panic!("missing --json on {}", cmd.get_name()));
            assert_eq!(arg.get_short(), None, "--json must not define a short flag");
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "--json must not define aliases on {}",
                cmd.get_name()
            );
        }
    }
}
