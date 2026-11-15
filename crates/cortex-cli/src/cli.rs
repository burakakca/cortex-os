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
    /// Thin meta-harness over external `srt` / `container-use` isolation.
    Orchestrate(OrchestrateArgs),
    /// Manage `SHA-256` pinned SCIP and model toolchains (`toolchains.lock.json`).
    Toolchain(ToolchainArgs),
}

impl Commands {
    /// Enforce subcommand-gated lazy init policy (§2.3 & §5.2):
    /// `ci-check`, `doctor`, `mcp-stdio` (`+0 MB` RAM), `calibrate`, `adr`, `toolchain`, and
    /// `hook-agy pre-tool-use` (plus `--self-test`) touch `0` model files and `0` SQLite
    /// connections on startup and execution.
    pub fn init_policy(&self) -> CommandInitPolicy {
        match self {
            Self::CiCheck(_)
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
    #[arg(long, default_value_t = 1)]
    pub tier: u8,
    #[arg(long)]
    pub base: Option<String>,
    #[arg(long)]
    pub head: Option<String>,
    #[arg(long = "head-tree")]
    pub head_tree: Option<String>,
    #[arg(long = "no-ignore")]
    pub no_ignore: bool,
    #[arg(long = "ci-ephemeral")]
    pub ci_ephemeral: bool,
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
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
pub struct OrchestrateArgs {
    #[arg(long)]
    pub runner: String,
    #[arg(long)]
    pub cmd: String,
    #[arg(long = "max-retries", default_value_t = 2)]
    pub max_retries: u8,
}

#[derive(Debug, Clone, Args)]
pub struct ToolchainArgs {
    #[command(subcommand)]
    pub action: ToolchainSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ToolchainSubcommand {
    Install {
        tool: String,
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
        let ci = Cli::try_parse_from(["cortex", "ci-check", "--tier", "1", "--no-ignore"]).unwrap();
        assert_eq!(
            ci.command.unwrap().init_policy(),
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
