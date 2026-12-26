//! Stateless `ci-check`, `eval`, `scip`, `critic`, `synthesize-rule`, and `orchestrate` CLI argument structs.

#![forbid(unsafe_code)]

use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct CiCheckArgs {
    /// Gate tier (`1`: stateless AST + tamper + suppression + route-guard; `2`: Tier 1 + SCIP path assertions).
    #[arg(long, default_value_t = 1, help_heading = "Git & Diff Scope")]
    pub tier: u8,

    /// Trusted `--base` Git commit/ref (rules are loaded strictly from `--policy-dir` or `git show <base>:<path>`).
    #[arg(long, help_heading = "Git & Diff Scope")]
    pub base: Option<String>,

    /// Target `--head` Git commit/ref (defaults to `HEAD` when `--head-tree` is not set).
    #[arg(long, help_heading = "Git & Diff Scope")]
    pub head: Option<String>,

    /// Target Git tree OID (e.g. from `GIT_INDEX_FILE` `git write-tree` snapshot).
    #[arg(long = "head-tree", help_heading = "Git & Diff Scope")]
    pub head_tree: Option<String>,

    /// Materialized read-only `--base` policy directory (`<dir>/.cortex/rules` or `<dir>/*.yml`).
    #[arg(long = "policy-dir", help_heading = "Policy & Approval Overrides")]
    pub policy_dir: Option<PathBuf>,

    /// Precomputed two-endpoint rename map TSV (`git diff -M70% --name-status --diff-filter=R <base> <head>`).
    #[arg(long = "rename-map", help_heading = "Git & Diff Scope")]
    pub rename_map: Option<PathBuf>,

    /// Maximum route-guard / AST diff file fanout cap (`default = 200`).
    #[arg(long = "max-fanout-files", default_value_t = 200, help_heading = "Git & Diff Scope")]
    pub max_fanout_files: usize,

    /// Minimum AST node floor required before Jaccard rename exemption (`default = 15`).
    #[arg(long = "min-ast-nodes", default_value_t = 15, help_heading = "Git & Diff Scope")]
    pub min_ast_nodes: usize,

    /// Minimum normalized token floor required before Jaccard rename exemption (`default = 25`).
    #[arg(long = "min-normalized-tokens", default_value_t = 25, help_heading = "Git & Diff Scope")]
    pub min_normalized_tokens: usize,

    /// Path to `BASE` SCIP index (`.scip` protobuf or `.json`) for `--tier 2`.
    #[arg(long = "base-scip", help_heading = "SCIP Tier-2 Inputs")]
    pub base_scip: Option<PathBuf>,

    /// Additional sharded `BASE` `.scip`/`.json` index files merged into the base call graph.
    #[arg(long = "base-scip-shard", help_heading = "SCIP Tier-2 Inputs")]
    pub base_scip_shards: Vec<PathBuf>,

    /// Path to `HEAD` SCIP index (`.scip` protobuf or `.json`) for `--tier 2`.
    #[arg(long = "head-scip", help_heading = "SCIP Tier-2 Inputs")]
    pub head_scip: Option<PathBuf>,

    /// Additional sharded `HEAD` `.scip`/`.json` index files merged into the head call graph.
    #[arg(long = "head-scip-shard", help_heading = "SCIP Tier-2 Inputs")]
    pub head_scip_shards: Vec<PathBuf>,

    /// Ignore inline suppression comments during AST evaluation.
    #[arg(long = "no-ignore", help_heading = "Policy & Approval Overrides")]
    pub no_ignore: bool,

    /// Explicit human/CI approval (`cortex:policy-approved`) permitting protected governance/policy changes.
    #[arg(long = "policy-approved", help_heading = "Policy & Approval Overrides")]
    pub policy_approved: bool,

    /// Explicit human/CI approval (`cortex:suppression-approved`) permitting newly added suppression comments.
    #[arg(long = "suppression-approved", help_heading = "Policy & Approval Overrides")]
    pub suppression_approved: bool,

    /// Output file path for SARIF `2.1.0` report (written via `O_NOFOLLOW`).
    #[arg(long = "sarif-out", help_heading = "Paths & Output")]
    pub sarif_out: Option<PathBuf>,

    /// Ephemeral CI container mode (`CI=true --offline`).
    #[arg(long = "ci-ephemeral", help_heading = "Policy & Approval Overrides")]
    pub ci_ephemeral: bool,

    /// Offline execution mode (never trigger network or lazy remote fetches).
    #[arg(long, help_heading = "Policy & Approval Overrides")]
    pub offline: bool,

    /// Skip standalone worktree gitignored scan when caller already verified stateful `(path, sha256)` baseline.
    #[arg(long = "skip-worktree-ignored-probe", help_heading = "Policy & Approval Overrides")]
    pub skip_worktree_ignored_probe: bool,

    /// Workspace Git repository root (defaults to current working directory).
    #[arg(long, help_heading = "Paths & Output")]
    pub workspace: Option<PathBuf>,

    /// Emit structured JSON summary to stdout.
    #[arg(long, help_heading = "Paths & Output")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct EvalArgs {
    /// Path to the U-Gate benchmark corpus JSON (`n >= 200`, `FP <= 5%`, `FN <= 5%`).
    #[arg(
        long = "ugate-corpus",
        default_value = "eval/sprint2_ugate_corpus.json"
    )]
    pub ugate_corpus: PathBuf,
    /// Path to the hybrid recall benchmark corpus JSON (`n >= 200`, `MRR@5 >= 0.80`).
    #[arg(
        long = "recall-corpus",
        default_value = "eval/sprint2_recall_corpus.json"
    )]
    pub recall_corpus: PathBuf,
    /// Path to the multi-team PR pilot benchmark corpus JSON (`n >= 100`, `>= 3` teams, `FP < 5%`).
    #[arg(long = "pr-corpus", default_value = "eval/sprint5_pr_benchmark.json")]
    pub pr_corpus: PathBuf,
    /// Embedding backend selection (`auto`, `neural`, or `deterministic`; overrides `CORTEX_EMBEDDER`).
    #[arg(long, value_enum)]
    pub embedder: Option<crate::neural_embed::EmbedderSelectionMode>,
    /// Benchmark suite filter (`all`, `legacy`, `recall-e2e`, `scip`, `cognitive`, `guard-redteam`).
    #[arg(long, value_enum, default_value_t = crate::eval_quality::EvalSuiteFilter::All)]
    pub suite: crate::eval_quality::EvalSuiteFilter,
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
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Override `cortex serve` UDS socket path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Run the OS SCIP sandbox directly in-process instead of routing via `cortex serve`.
    #[arg(long)]
    pub direct: bool,
    /// Override target `cortex_code.sqlite` path for local `--direct` or `ingest` runs.
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,
    /// Override `$CORTEX_HOME` directory for local DB, cache, socket, and sandbox assets.
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Override macOS Seatbelt sandbox profile path (`--direct` mode only).
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Override Linux `bwrap` sandbox wrapper script path (`--direct` mode only).
    #[arg(long = "linux-sandbox-script")]
    pub linux_sandbox_script: Option<PathBuf>,
    /// Run a custom indexer command inside the SCIP sandbox (human sessions only).
    #[arg(long)]
    pub cmd: Option<String>,
    /// Relative or workspace-contained `.scip` / `.json` file to ingest directly.
    #[arg(long = "scip-file")]
    pub scip_file: Option<PathBuf>,
    /// Bypass the 10-second singleflight debounce window and force re-indexing.
    #[arg(long)]
    pub force: bool,
    /// Allow ephemeral CI-only container fallback when `CI=true` and `--offline` are set.
    #[arg(long = "ci-ephemeral")]
    pub ci_ephemeral: bool,
    /// Enforce offline indexer mode (required with `--ci-ephemeral`).
    #[arg(long)]
    pub offline: bool,
    /// Tighten ingested SCIP symbol sensitivity (`local-only|shareable|public`; never loosens repo ceiling).
    #[arg(long = "sensitivity", value_name = "LEVEL")]
    pub sensitivity: Option<String>,
    /// Subprocess timeout in seconds for SCIP indexing (1..=1800, default 180).
    #[arg(long = "timeout", value_name = "SECS")]
    pub timeout_secs: Option<u64>,
    /// Emit structured JSON output to stdout (including on errors).
    #[arg(long)]
    pub json: bool,
}

/// Parse a CLI or IPC SCIP sensitivity argument (`local-only|local_only|shareable|public`).
pub fn parse_scip_sensitivity_arg(raw: &str) -> Result<cortex_core::Sensitivity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "local-only" | "local_only" => Ok(cortex_core::Sensitivity::LocalOnly),
        "shareable" => Ok(cortex_core::Sensitivity::Shareable),
        "public" => Ok(cortex_core::Sensitivity::Public),
        other => Err(format!(
            "invalid --sensitivity '{other}': expected one of local-only, local_only, shareable, public"
        )),
    }
}

#[derive(Debug, Clone, Args)]
pub struct CriticArgs {
    #[arg(long = "files", value_delimiter = ',')]
    pub files: Vec<String>,
    #[arg(long)]
    pub diff: Option<String>,
    #[arg(long = "packs-dir")]
    pub packs_dir: Option<PathBuf>,
    #[arg(long = "candidates-json")]
    pub candidates_json: Option<String>,
    /// Retired duplicate flag (use `cortex synthesize-rule --bundle <PATH>`).
    #[arg(long = "synthesize-rule", hide = true)]
    pub synthesize_rule: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct SynthesizeRuleArgs {
    pub bundle_pos: Option<PathBuf>,
    #[arg(long = "bundle")]
    pub bundle: Option<PathBuf>,
    #[arg(long = "rule-yaml")]
    pub rule_yaml: Option<String>,
    #[arg(long)]
    pub description: Option<String>,
    #[arg(long = "generator-id")]
    pub generator_id: Option<String>,
    #[arg(long = "tester-id")]
    pub tester_id: Option<String>,
    #[arg(long = "must-catch")]
    pub must_catch: Vec<String>,
    #[arg(long = "must-pass")]
    pub must_pass: Vec<String>,
    #[arg(long = "clean-dir")]
    pub clean_dir: Option<PathBuf>,
    #[arg(long = "out-dir")]
    pub out_dir: Option<PathBuf>,
    #[arg(long = "no-stage")]
    pub no_stage: bool,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OrchestrateArgs {
    /// Isolation runner backend (`srt` or `container-use`).
    #[arg(long, help_heading = "Execution & Isolation")]
    pub runner: String,
    /// Target agent harness (`agy`, `claude`, `codex`, `opencode`, `pi`; accepts `antigravity`, `claude-code`) for curated `--runner srt` API egress staging.
    #[arg(long, value_name = "HARNESS", help_heading = "Execution & Isolation")]
    pub agent: Option<String>,
    /// Command executed inside the isolated runner.
    #[arg(long, help_heading = "Execution & Isolation")]
    pub cmd: String,
    /// Base Git ref for diff and CI checks.
    #[arg(long, help_heading = "Execution & Isolation")]
    pub base: Option<String>,
    /// Run isolated execution inside a temporary detached `git worktree` (RAII cleaned on exit).
    #[arg(long, help_heading = "Execution & Isolation")]
    pub worktree: bool,
    /// Seed attempt-1 repair feedback from an existing OASIS SARIF `2.1.0` report.
    #[arg(long = "from-sarif", help_heading = "Repair & Checkpointing")]
    pub from_sarif: Option<PathBuf>,
    /// Resume an interrupted `cortex orchestrate` run from a `0600` checkpoint (`TRACE_ID`).
    #[arg(long, help_heading = "Repair & Checkpointing")]
    pub resume: Option<String>,
    /// Strip sensitive API key/token env vars from child subagent processes and redact leaked values (ON by default).
    #[arg(long = "redact-secrets", default_value_t = true, action = clap::ArgAction::SetTrue, help_heading = "Secrets & Runtime Paths")]
    pub redact_secrets: bool,
    /// Explicit environment variable names permitted through `--redact-secrets` (repeatable).
    #[arg(long = "allow-secret-env", help_heading = "Secrets & Runtime Paths")]
    pub allow_secret_env: Vec<String>,
    /// Path to `BASE` SCIP index for Tier-2 checks.
    #[arg(long = "base-scip", help_heading = "Repair & Checkpointing")]
    pub base_scip: Option<PathBuf>,
    /// Path to `HEAD` SCIP index for Tier-2 checks.
    #[arg(long = "head-scip", help_heading = "Repair & Checkpointing")]
    pub head_scip: Option<PathBuf>,
    /// Maximum repair retry iterations (bounded at 2).
    #[arg(long = "max-retries", default_value_t = 2, help_heading = "Repair & Checkpointing")]
    pub max_retries: u8,
    /// Optional test command executed after each attempt.
    #[arg(long = "test-cmd", help_heading = "Repair & Checkpointing")]
    pub test_cmd: Option<String>,
    /// Target workspace directory (defaults to current working directory).
    #[arg(long, help_heading = "Paths & Output")]
    pub workspace: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override.
    #[arg(long = "cortex-home", help_heading = "Secrets & Runtime Paths")]
    pub cortex_home: Option<PathBuf>,
    /// Explicit path to `srt` executable.
    #[arg(long = "srt-bin", help_heading = "Secrets & Runtime Paths")]
    pub srt_bin: Option<PathBuf>,
    /// Explicit path to `container-use` executable.
    #[arg(long = "container-use-bin", help_heading = "Secrets & Runtime Paths")]
    pub container_use_bin: Option<PathBuf>,
    /// Explicit path to `.srt-settings.json` profile.
    #[arg(long = "srt-settings", help_heading = "Secrets & Runtime Paths")]
    pub srt_settings: Option<PathBuf>,
    /// Explicit subagent trace identifier override.
    #[arg(long = "origin-trace-id", help_heading = "Secrets & Runtime Paths")]
    pub origin_trace_id: Option<String>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long, help_heading = "Paths & Output")]
    pub db: Option<PathBuf>,
    /// Candidate rule utterances to evaluate post-run.
    #[arg(long = "candidate-utterance", help_heading = "Repair & Checkpointing")]
    pub candidate_utterances: Vec<String>,
    /// [DEPRECATED in v3.9.0; scheduled for removal in v4.0.0] Ignored language hint (U-Gate is language-agnostic).
    #[arg(long, help_heading = "Paths & Output")]
    pub lang: Option<String>,
    /// Emit structured JSON output.
    #[arg(long, help_heading = "Paths & Output")]
    pub json: bool,
}
