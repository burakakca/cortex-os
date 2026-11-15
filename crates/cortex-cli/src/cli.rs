//! `clap` command-line surface for `cortex` (`serve`, `recall`, `status`, `mcp-stdio`,
//! `hook-agy`, `calibrate`, `bootstrap`, `decide`, `approve`, `adr stamp --staged`,
//! `ingest-hook`, `eval`, `doctor`, `ci-check`, plus Sprint 3..5 entrypoints).

#![forbid(unsafe_code)]

use crate::runtime_init::CommandInitPolicy;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "cortex",
    version = env!("CARGO_PKG_VERSION"),
    about = "CORTEX-OS v3.3-FINAL Neuro-Symbolic Exocortex & Stateless PR Governance Kernel",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print binary version and active quantization profile.
    #[arg(short = 'V', long = "version", global = false)]
    pub version: bool,

    /// Run in-process `ast-grep-core` smoke verification alongside `--version` (`DOC-02`).
    #[arg(long = "ast-grep", global = false)]
    pub ast_grep: bool,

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
    /// Stateless Tier 1 / Tier 2 PR governance gate (`< 120 MB` RSS, zero model/SQLite init).
    CiCheck(CiCheckArgs),
    /// Preflight environment, socket, toolchain, and Antigravity plugin audit (`DOC-01..08`).
    Doctor(DoctorArgs),
    /// Google Antigravity (`agy` CLI / IDE / 2.0) lifecycle hook bridge.
    HookAgy(HookAgyArgs),
    /// Google Gemini CLI (`gemini`) lifecycle hook bridge (`before-agent`, `before-tool`, `after-agent`).
    #[command(name = "hook-gemini")]
    HookGemini(HookGeminiArgs),
    /// Claude Code (`claude`) lifecycle hook bridge (`user-prompt-submit`, `pre-tool-use`, `stop`).
    #[command(name = "hook-claude")]
    HookClaude(HookClaudeArgs),
    /// Cursor (`cursor`) lifecycle hook bridge (`before-shell`, `stop`).
    #[command(name = "hook-cursor")]
    HookCursor(HookCursorArgs),
    /// Zero-extra-RAM (`+0 MB`) stdio MCP Exocortex bridge to `cortex serve`.
    McpStdio(McpStdioArgs),
    /// Interactive or deterministic 12-dilemma constitution calibration (`_genesis/constitution.yaml`).
    Calibrate(CalibrateArgs),
    /// Bootstrap repository decisions and native IDE/agent plugins (`.agents/plugins/cortex-os/`).
    Bootstrap(BootstrapArgs),
    /// Record a direct local human architectural decision (`HUMAN_VERIFIED`).
    Decide(DecideArgs),
    /// Approve a pending HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `MODIFY_CONSTITUTIONAL`).
    Approve(ApproveArgs),
    /// Architectural Decision Record (ADR) utilities (`cortex adr stamp --staged`).
    Adr(AdrArgs),
    /// Route candidate utterances, `.jsonl` transcripts, or `.md` files through `LanguageProfile` U-Gate.
    IngestHook(IngestHookArgs),
    /// Run quantitative `U-Gate` (`FP/FN <= 5%`) and `recall_context` (`MRR@5 >= 0.80`) benchmark gates.
    Eval(EvalArgs),
    /// Daemon-mediated secret-protected SCIP sandbox indexer & `cortex_code.sqlite` ingestor (`EP-04`).
    Scip(ScipArgs),
    /// `.cortex-pack` Tag Router (`<= 2` cartridges) & `3-Hop` `falsifiable_if` (`>= 0.75`) Chess Critic (`EP-04`).
    Critic(CriticArgs),
    /// Blind Dual-Agent in-process `ast-grep-core` rule synthesis gate (`EXO-V33-03`, `EP-04`).
    #[command(name = "synthesize-rule")]
    SynthesizeRule(SynthesizeRuleArgs),
    /// Thin meta-harness over external `srt` / `container-use` isolation.
    Orchestrate(OrchestrateArgs),
    /// Manage `SHA-256` pinned SCIP and model toolchains (`toolchains.lock.json`).
    Toolchain(ToolchainArgs),
}

impl Commands {
    /// Enforce subcommand-gated lazy init policy (§2.3 & §5.2):
    /// `ci-check`, `synthesize-rule`, `doctor`, `mcp-stdio` (`+0 MB` RAM), `calibrate`, `adr`,
    /// `toolchain`, and `hook-agy pre-tool-use` (plus `--self-test`) touch `0` model files
    /// and `0` SQLite connections on startup and execution.
    pub fn init_policy(&self) -> CommandInitPolicy {
        match self {
            Self::CiCheck(_)
            | Self::SynthesizeRule(_)
            | Self::Doctor(_)
            | Self::McpStdio(_)
            | Self::Calibrate(_)
            | Self::Adr(_)
            | Self::Toolchain(_) => CommandInitPolicy::StatelessZeroModel,
            Self::HookAgy(args) => {
                if args.self_test
                    || matches!(
                        args.event,
                        Some(HookAgyEvent::PreToolUse | HookAgyEvent::PreInvocation)
                    )
                {
                    CommandInitPolicy::StatelessZeroModel
                } else {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            }
            Self::HookGemini(args) => {
                if args.self_test
                    || matches!(
                        args.event,
                        Some(HookGeminiEvent::BeforeTool | HookGeminiEvent::BeforeAgent)
                    )
                {
                    CommandInitPolicy::StatelessZeroModel
                } else {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            }
            Self::HookClaude(args) => {
                if args.self_test
                    || matches!(
                        args.event,
                        Some(HookClaudeEvent::PreToolUse | HookClaudeEvent::UserPromptSubmit)
                    )
                {
                    CommandInitPolicy::StatelessZeroModel
                } else {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            }
            Self::HookCursor(args) => {
                if args.self_test || matches!(args.event, Some(HookCursorEvent::BeforeShell)) {
                    CommandInitPolicy::StatelessZeroModel
                } else {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            }
            Self::Serve(_)
            | Self::Recall(_)
            | Self::Status(_)
            | Self::Bootstrap(_)
            | Self::Decide(_)
            | Self::Approve(_)
            | Self::IngestHook(_)
            | Self::Eval(_)
            | Self::Scip(_)
            | Self::Critic(_)
            | Self::Orchestrate(_) => CommandInitPolicy::LazyStatefulAllowed,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Explicit UDS socket path (defaults to `CORTEX_SOCKET_PATH` or `~/.cortex/run/daemon.sock`).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// macOS `launchd` `Sockets` dictionary key (e.g. `Listeners`).
    #[arg(long = "launchd-socket")]
    pub launchd_socket: Option<String>,

    /// Send `READY=1` to `NOTIFY_SOCKET` once the UDS listener is active.
    #[arg(long = "systemd-notify")]
    pub systemd_notify: bool,

    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Path to `cortex_code.sqlite` (defaults to `$CORTEX_HOME/cortex_code.sqlite`).
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,

    /// Worker thread budget (`2 MiB` stack per thread).
    #[arg(long, default_value_t = 2)]
    pub workers: usize,

    /// Mark local LLM endpoint verified (allows `strictly_local` when requested; default false = fail-closed `cloud_llm`).
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RecallArgs {
    /// Natural-language or symbol search query.
    pub query: String,

    /// Workspace directory used to resolve `ws_cap.token` (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Optional workspace sub-namespace (`<bound_ns>` or `<bound_ns>::<sub>`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Context token budget cap.
    #[arg(long = "token-budget", default_value_t = 2048)]
    pub token_budget: usize,

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON response instead of raw `<cortex_context_<nonce>>` XML.
    #[arg(long)]
    pub json: bool,

    /// Indicate verified local endpoint for `CORTEX_EGRESS_MODE=strictly_local`.
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    /// Workspace directory used to resolve `ws_cap.token` (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CiCheckArgs {
    /// Gate tier (`1`: stateless AST + tamper + suppression + route-guard; `2`: Tier 1 + SCIP path assertions).
    #[arg(long, default_value_t = 1)]
    pub tier: u8,

    /// Trusted `--base` Git commit/ref (rules are loaded strictly from `--policy-dir` or `git show <base>:<path>`).
    #[arg(long)]
    pub base: Option<String>,

    /// Target `--head` Git commit/ref (defaults to `HEAD` when `--head-tree` is not set).
    #[arg(long)]
    pub head: Option<String>,

    /// Target Git tree OID (e.g. from `GIT_INDEX_FILE` `git write-tree` snapshot).
    #[arg(long = "head-tree")]
    pub head_tree: Option<String>,

    /// Materialized read-only `--base` policy directory (`<dir>/.cortex/rules` or `<dir>/*.yml`).
    #[arg(long = "policy-dir")]
    pub policy_dir: Option<PathBuf>,

    /// Precomputed two-endpoint rename map TSV (`git diff -M70% --name-status --diff-filter=R <base> <head>`).
    #[arg(long = "rename-map")]
    pub rename_map: Option<PathBuf>,

    /// Maximum route-guard / AST diff file fanout cap (`default = 200`).
    #[arg(long = "max-fanout-files", default_value_t = 200)]
    pub max_fanout_files: usize,

    /// Minimum AST node floor required before Jaccard rename exemption (`default = 15`).
    #[arg(long = "min-ast-nodes", default_value_t = 15)]
    pub min_ast_nodes: usize,

    /// Minimum normalized token floor required before Jaccard rename exemption (`default = 25`).
    #[arg(long = "min-normalized-tokens", default_value_t = 25)]
    pub min_normalized_tokens: usize,

    /// Path to `BASE` SCIP index (`.scip` protobuf, `.json`, or `.sqlite`) for `--tier 2`.
    #[arg(long = "base-scip")]
    pub base_scip: Option<PathBuf>,

    /// Path to `HEAD` SCIP index (`.scip` protobuf, `.json`, or `.sqlite`) for `--tier 2`.
    #[arg(long = "head-scip")]
    pub head_scip: Option<PathBuf>,

    /// Ignore inline `// ast-grep-ignore` and `// cortex-ignore` comments during AST evaluation.
    #[arg(long = "no-ignore")]
    pub no_ignore: bool,

    /// Explicit human/CI approval (`cortex:policy-approved`) permitting protected governance/policy changes.
    #[arg(long = "policy-approved")]
    pub policy_approved: bool,

    /// Explicit human/CI approval (`cortex:suppression-approved`) permitting newly added suppression comments.
    #[arg(long = "suppression-approved")]
    pub suppression_approved: bool,

    /// Output file path for SARIF `2.1.0` report (written via `O_NOFOLLOW`).
    #[arg(long = "sarif-out")]
    pub sarif_out: Option<PathBuf>,

    /// Ephemeral CI container mode (`CI=true --offline`).
    #[arg(long = "ci-ephemeral")]
    pub ci_ephemeral: bool,

    /// Offline execution mode (never trigger network or lazy remote fetches).
    #[arg(long)]
    pub offline: bool,

    /// Skip standalone worktree gitignored scan when caller already verified stateful `(path, sha256)` baseline.
    #[arg(long = "skip-worktree-ignored-probe")]
    pub skip_worktree_ignored_probe: bool,

    /// Workspace Git repository root (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Emit structured JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookAgyEvent {
    #[value(name = "pre-invocation")]
    PreInvocation,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookAgyArgs {
    #[arg(value_enum)]
    pub event: Option<HookAgyEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookGeminiEvent {
    #[value(name = "before-agent")]
    BeforeAgent,
    #[value(name = "before-tool")]
    BeforeTool,
    #[value(name = "after-agent")]
    AfterAgent,
}

#[derive(Debug, Clone, Args)]
pub struct HookGeminiArgs {
    #[arg(value_enum)]
    pub event: Option<HookGeminiEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookClaudeEvent {
    #[value(name = "user-prompt-submit")]
    UserPromptSubmit,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookClaudeArgs {
    #[arg(value_enum)]
    pub event: Option<HookClaudeEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookCursorEvent {
    #[value(name = "before-shell")]
    BeforeShell,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookCursorArgs {
    #[arg(value_enum)]
    pub event: Option<HookCursorEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct McpStdioArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CalibrateArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Use principal-track defaults for all 12 engineering dilemmas without interactive stdin prompts.
    #[arg(long)]
    pub defaults: bool,
    /// Comma-separated 12 answers (`A` or `B`, e.g. `A,A,A,A,A,A,A,A,A,A,A,A`).
    #[arg(long)]
    pub answers: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootstrapTarget {
    Antigravity,
    Gemini,
    Claude,
    Cursor,
    All,
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    #[arg(long, value_enum, default_value_t = BootstrapTarget::Antigravity)]
    pub target: BootstrapTarget,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct DecideArgs {
    #[arg(long)]
    pub title: String,
    #[arg(long)]
    pub body: String,
    #[arg(long, default_value = "two_way_door")]
    pub reversibility: String,
    #[arg(long, default_value = "shareable")]
    pub sensitivity: String,
    #[arg(long)]
    pub uid: Option<String>,
    #[arg(long)]
    pub namespace: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ApproveArgs {
    pub mutation_id: String,
    #[arg(long, default_value = "local_human_cli")]
    pub reviewer: String,
    #[arg(long)]
    pub note: Option<String>,
    /// Target sensitivity when promoting `PROMOTE_TEACH_RULE` (`shareable`, `local_only`, or `public`).
    #[arg(long, default_value = "shareable")]
    pub sensitivity: String,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AdrArgs {
    #[command(subcommand)]
    pub action: AdrSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AdrSubcommand {
    /// Stamp staged `.md` ADR files with `O_NOFOLLOW` and partial-staging (`git add -p`) protection.
    Stamp {
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Args)]
pub struct IngestHookArgs {
    /// Single candidate utterance text to evaluate via `LanguageProfile` Step 0 + U-Gate.
    #[arg(long)]
    pub text: Option<String>,
    /// BCP-47 language tag (`tr`, `en`, or fallback ISO code).
    #[arg(long, default_value = "tr")]
    pub lang: String,
    /// Read-only `.md` decision file to ingest without modifying the working-tree file.
    #[arg(long)]
    pub md: Option<PathBuf>,
    /// Verified `.jsonl` session transcript file to sync via `transcript_watermarks`.
    #[arg(long)]
    pub transcript: Option<PathBuf>,
    #[arg(long = "conversation-id")]
    pub conversation_id: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long = "origin-trace-id")]
    pub origin_trace_id: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct EvalArgs {
    /// Path to the U-Gate benchmark corpus JSON (`n >= 200`, `FP <= 5%`, `FN <= 5%`).
    #[arg(long = "ugate-corpus", default_value = "eval/sprint2_ugate_corpus.json")]
    pub ugate_corpus: PathBuf,
    /// Path to the hybrid recall benchmark corpus JSON (`n >= 200`, `MRR@5 >= 0.80`).
    #[arg(long = "recall-corpus", default_value = "eval/sprint2_recall_corpus.json")]
    pub recall_corpus: PathBuf,
    /// Path to the Sprint 5 multi-team PR pilot benchmark corpus JSON (`n >= 100`, `>= 3` teams, `FP < 5%`).
    #[arg(long = "pr-corpus", default_value = "eval/sprint5_pr_benchmark.json")]
    pub pr_corpus: PathBuf,
    /// Emit structured JSON benchmark summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ScipArgs {
    #[command(subcommand)]
    pub action: Option<ScipSubcommand>,

    #[command(flatten)]
    pub opts: ScipCommonOpts,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ScipSubcommand {
    /// Run SCIP indexing via `0600` UDS `cortex serve` (`run_scip`) or `--direct` OS sandbox.
    Index(ScipCommonOpts),
    /// Validate and ingest an existing `.scip` binary or `.json` SCIP index into `cortex_code.sqlite`.
    Ingest(ScipCommonOpts),
}

#[derive(Debug, Clone, Default, Args)]
pub struct ScipCommonOpts {
    /// Workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Explicit `0600` UDS daemon socket path (`cortex serve`).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Execute OS sandbox directly in-process instead of routing over `0600` UDS `cortex serve`.
    #[arg(long)]
    pub direct: bool,

    /// Explicit `cortex_code.sqlite` path when running `--direct` or `ingest`.
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,

    /// Explicit `$CORTEX_HOME` directory override for `--direct` mode.
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,

    /// Explicit macOS Seatbelt `.sb` profile override for `--direct` mode.
    #[arg(long)]
    pub profile: Option<PathBuf>,

    /// Explicit Linux sandbox script override for `--direct` mode.
    #[arg(long = "linux-sandbox-script")]
    pub linux_sandbox_script: Option<PathBuf>,

    /// Custom indexer command run strictly inside the OS sandbox.
    #[arg(long)]
    pub cmd: Option<String>,

    /// Existing `.scip` protobuf or `.json` SCIP index file to validate and ingest.
    #[arg(long = "scip-file")]
    pub scip_file: Option<PathBuf>,

    /// Bypass the 10-second per-workspace debounce window (still serialized under `singleflight`).
    #[arg(long)]
    pub force: bool,

    /// Allow Tier-3 ephemeral container fallback ONLY when `CI=true` and `--offline` is set.
    #[arg(long = "ci-ephemeral")]
    pub ci_ephemeral: bool,

    /// Enforce offline mode (`CARGO_NET_OFFLINE=true` / `--frozen-lockfile`).
    #[arg(long)]
    pub offline: bool,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CriticArgs {
    /// Changed repository-relative file paths (comma-separated or repeated `--files`).
    #[arg(long = "files", value_delimiter = ',')]
    pub files: Vec<String>,

    /// Optional git revision range (`BASE..HEAD`) to derive changed files from `git diff --name-only`.
    #[arg(long)]
    pub diff: Option<String>,

    /// Directory containing `.cortex-pack/*.pack` domain cartridges (defaults to `<workspace>/.cortex-pack`).
    #[arg(long = "packs-dir")]
    pub packs_dir: Option<PathBuf>,

    /// Inline JSON array or path to a JSON file of raw `3-Hop` critique candidates to post-filter.
    #[arg(long = "candidates-json")]
    pub candidates_json: Option<String>,

    /// Optional dual-agent `ast-grep` rule synthesis bundle JSON path (`must_catch >= 3` & `must_pass` 100%).
    #[arg(long = "synthesize-rule")]
    pub synthesize_rule: Option<PathBuf>,

    /// Workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Optional `cortex.sqlite` path.
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Optional `cortex_code.sqlite` path for 1-hop symbol neighbor tag routing.
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct SynthesizeRuleArgs {
    /// Optional positional path to a Dual-Agent synthesis bundle JSON file.
    pub bundle_pos: Option<PathBuf>,

    /// Explicit path to a Dual-Agent synthesis bundle JSON file.
    #[arg(long = "bundle")]
    pub bundle: Option<PathBuf>,

    /// Path to a draft `ast-grep` rule YAML file (or inline YAML when `--bundle` is omitted).
    #[arg(long = "rule-yaml")]
    pub rule_yaml: Option<String>,

    /// Blind natural-language rule description shown to the adversarial tester (pattern hidden).
    #[arg(long)]
    pub description: Option<String>,

    /// Producer / generator agent identifier (`generator_agent_id != blind_tester_agent_id`).
    #[arg(long = "generator-id")]
    pub generator_id: Option<String>,

    /// Blind adversarial tester agent identifier (`blind_tester_agent_id != generator_agent_id`).
    #[arg(long = "tester-id")]
    pub tester_id: Option<String>,

    /// Positive `must_catch` code snippets (`>= 3` structurally distinct AST variants).
    #[arg(long = "must-catch")]
    pub must_catch: Vec<String>,

    /// Negative `must_pass` clean code snippets (`0` false positives allowed).
    #[arg(long = "must-pass")]
    pub must_pass: Vec<String>,

    /// Optional directory of clean repository source files that must also produce `0` matches.
    #[arg(long = "clean-dir")]
    pub clean_dir: Option<PathBuf>,

    /// Optional destination rules directory override (defaults to `<workspace>/.cortex/rules`).
    #[arg(long = "out-dir")]
    pub out_dir: Option<PathBuf>,

    /// Validate only without writing `.cortex/rules/<id>.yml` to disk.
    #[arg(long = "no-stage")]
    pub no_stage: bool,

    /// Workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Emit structured JSON synthesis report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OrchestrateArgs {
    /// External isolation runner (`srt`, `container-use`, or `direct-test` for host test harnesses).
    #[arg(long)]
    pub runner: String,

    /// Subagent command string executed inside the isolation boundary.
    #[arg(long)]
    pub cmd: String,

    /// Trusted `--base` Git commit/ref (defaults to `HEAD`).
    #[arg(long)]
    pub base: Option<String>,

    /// Optional `BASE` SCIP index path (enables Tier 2 reachability diff when paired with `--head-scip`).
    #[arg(long = "base-scip")]
    pub base_scip: Option<PathBuf>,

    /// Optional `HEAD` SCIP index path for Tier 2 reachability diff.
    #[arg(long = "head-scip")]
    pub head_scip: Option<PathBuf>,

    /// Maximum mechanical retry budget (`1 + max_retries` total attempts; default `2` -> `3` total attempts).
    #[arg(long = "max-retries", default_value_t = 2)]
    pub max_retries: u8,

    /// Optional mechanical test command executed after `ci-check` passes.
    #[arg(long = "test-cmd")]
    pub test_cmd: Option<String>,

    /// Workspace Git repository root (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Optional `$CORTEX_HOME` override (stages `0400` settings under `<cortex_home>/run/`).
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,

    /// Optional explicit `srt` executable path override.
    #[arg(long = "srt-bin")]
    pub srt_bin: Option<PathBuf>,

    /// Optional explicit `container-use` executable path override.
    #[arg(long = "container-use-bin")]
    pub container_use_bin: Option<PathBuf>,

    /// Optional explicit `.srt-settings.json` file override (`O_NOFOLLOW` validated).
    #[arg(long = "srt-settings")]
    pub srt_settings: Option<PathBuf>,

    /// Explicit `origin_trace_id` tag injected into subagent env and quarantine metadata.
    #[arg(long = "origin-trace-id")]
    pub origin_trace_id: Option<String>,

    /// Optional `cortex.sqlite` path for quarantining `--candidate-utterance` entries.
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Optional subagent candidate utterances to quarantine strictly as `PROVISIONAL` + `local_only`.
    #[arg(long = "candidate-utterance")]
    pub candidate_utterances: Vec<String>,

    /// BCP-47 language tag for `--candidate-utterance` (`tr`, `en`, etc.).
    #[arg(long, default_value = "tr")]
    pub lang: String,

    /// Emit structured JSON orchestration report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ToolchainArgs {
    #[command(subcommand)]
    pub action: ToolchainSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ToolchainSubcommand {
    Install {
        tool: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, default_value = "toolchains.lock.json")]
        lockfile: PathBuf,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        archive: Option<PathBuf>,
        #[arg(long = "dest-root")]
        dest_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subcommand_policies_gate_stateless_commands() {
        let ci = Cli::try_parse_from([
            "cortex",
            "ci-check",
            "--tier",
            "1",
            "--base",
            "abc1234",
            "--head",
            "def5678",
            "--policy-dir",
            "/policy-base",
            "--rename-map",
            "/run-meta/rename-map.tsv",
            "--max-fanout-files",
            "200",
            "--min-ast-nodes",
            "15",
            "--min-normalized-tokens",
            "25",
            "--no-ignore",
            "--sarif-out",
            "/out/cortex-tier1.sarif",
        ])
        .unwrap();
        assert_eq!(
            ci.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let ci2 = Cli::try_parse_from([
            "cortex",
            "ci-check",
            "--tier",
            "2",
            "--base",
            "abc1234",
            "--head",
            "def5678",
            "--policy-dir",
            "/policy-base",
            "--base-scip",
            "/scip/base.scip",
            "--head-scip",
            "/scip/head.scip",
            "--no-ignore",
            "--sarif-out",
            "/out/cortex-tier2.sarif",
        ])
        .unwrap();
        assert_eq!(
            ci2.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let synth = Cli::try_parse_from(["cortex", "synthesize-rule", "--bundle", "bundle.json"])
            .unwrap();
        assert_eq!(
            synth.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let doc = Cli::try_parse_from(["cortex", "doctor"]).unwrap();
        assert_eq!(
            doc.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let mcp = Cli::try_parse_from(["cortex", "mcp-stdio"]).unwrap();
        assert_eq!(
            mcp.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let pre_tool = Cli::try_parse_from(["cortex", "hook-agy", "pre-tool-use"]).unwrap();
        assert_eq!(
            pre_tool.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let adr = Cli::try_parse_from(["cortex", "adr", "stamp", "--staged"]).unwrap();
        assert_eq!(
            adr.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let serve = Cli::try_parse_from(["cortex", "serve"]).unwrap();
        assert_eq!(
            serve.command.unwrap().init_policy(),
            CommandInitPolicy::LazyStatefulAllowed
        );
    }
}
