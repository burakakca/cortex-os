# CORTEX-OS Features and Full CLI Reference

- **Document Scope:** Root Flags, 3-Tier `CommandInitPolicy`, Complete Reference for all 44 CLI Subcommands, Flags & Environment Variables (`CORTEX_EMBEDDER`), Canonical Exit Codes, `+0 MB` Exocortex MCP Tools & 5 Prompt Workflows, `DIL-01..12` Calibration Matrix, `.cortex-pack` Critic, and Blind Dual-Agent AST Rule Synthesis
- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) | [Docs Index & ADR Registry](./README.md) | [Getting Started](./product-overview-and-getting-started.md) | [Team Governance](./team-and-multi-discipline-governance.md) | [Security Hardening](./security-hardening-and-trust-boundaries.md) | [Architecture](./architecture-and-internals.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md)

---

## 1. Root Flags, Environment Variables & 3-Tier Runtime Capability Policy (`CommandInitPolicy`, `ADR-0006` §2)

The `cortex` binary enforces an active **3-tier runtime capability guard** (`AtomicU8` policy state checked directly inside `SqlitePool::open` and `NeuralEmbedder::init`, failing closed on policy violations) so lightweight hooks (`< 15 ms`), audit/lint verifiers, and CI gates (`< 120 MB` RSS) never load embedding weights or open SQLite handles unnecessarily:

```bash
# Print binary version, build provenance, schema contract, and active quantization profile
# (macOS: `...-candle-f16`; Linux GNU: `...-ort-qint8`; Linux musl: `...-tract-qint8`)
cortex -V
cortex --version
# -> cortex <version> (build=<version>, schema=3.5.0-FINAL, profile=multilingual-e5-small-v1-candle-f16)

# Verify the in-process ast-grep-core engine alongside version metadata (DOC-02)
cortex --version --ast-grep
# -> cortex <version> (build=<version>, schema=3.5.0-FINAL, profile=multilingual-e5-small-v1-candle-f16, ast-grep-core=in-process-ok, smoke_matches=1)
```

### Core Environment Variables

| Environment Variable | Accepted Values / Purpose | Commands Honoring It |
| :--- | :--- | :--- |
| **`CORTEX_EMBEDDER`** | `auto` *(default)* \| `neural` \| `deterministic` (invalid values exit `64`; CLI `--embedder` overrides env on `cortex eval`; mismatched override while `cortex serve` is listening fails closed on default `cortex.sqlite` to prevent `snapshot.bin` thrash). Non-neural modes disable passive `Stop`-hook harvesting (`passive U-Gate disabled (non-neural)`). | `serve`, `eval`, `consolidate`, `status`, `doctor`, and local stateful CLI engines |
| **`CORTEX_HOME`** | Override global state directory (default `~/.cortex` for `cortex.sqlite`, `cortex_code.sqlite`, `events.sqlite`, `models/`, `grants/`, `profile.yaml`, `upgrades/`). | All stateful, daemon, service, grant, and toolchain commands |
| **`CORTEX_TOOLCHAINS_LOCKFILE`** | Override model-only `toolchains.lock.json` lookup path for SHA-256 weight/runtime verification. | Neural embedder loader & `toolchain` |
| **`CORTEX_RELAY_TOKENS`** | Project token map for `cortex relay serve` (preferred alongside `0600` `--token-file` over deprecated `--token` argv). | `relay serve` |
| **`CORTEX_EGRESS_MODE`** | Client egress hint (`cloud_llm` default fail-closed; `strictly_local` requires verified local endpoint). | `mcp-stdio`, `recall`, hooks |
| **`CORTEX_ORIGIN_TRACE_ID`** | Subagent ancestry quarantine marker set by `cortex orchestrate` (blocks governance mutations & `cortex_teach_rule` with `EXIT 78` / `-32001`). | Hooks, `serve`, `mcp-stdio`, governance CLI commands |
| **`CORTEX_LOCAL_METRICS`** | `1` \| `true` — opt in to strictly local `$CORTEX_HOME/metrics.jsonl` Layer 5 quality telemetry on uninitialized `$CORTEX_HOME` directories or debug builds targeting default `$HOME/.cortex` (`0` cloud egress; debug builds skip default `$HOME/.cortex` unless opted in or given an explicit non-default `CORTEX_HOME`, `DF-314-08`). | Hooks, `mcp-stdio`, `stats quality` |
| **`CORTEX_DISABLE_LOCAL_METRICS`** | `1` \| `true` — explicitly disable local `$CORTEX_HOME/metrics.jsonl` quality telemetry writes. | Hooks, `mcp-stdio` |

### 3-Tier `CommandInitPolicy` Matrix

| Policy Class | Mechanical Runtime Guarantee | Subcommands Covered |
| :--- | :--- | :--- |
| **`StatelessZeroDb`** | **0 SQLite opens AND 0 ML model weight loads**; guarantees `< 15 ms` hook latency and `< 120 MB` CI RSS. | `ci-check`, `synthesize-rule`, `doctor`, `calibrate` *(default, without `--db`)*, `policy` (`show\|verify\|reseal\|protect\|relax-default\|ci-block-tier2a\|external-host\|git-local-write\|sign`), `toolchain`, `spec to-adr`, `devcontainer init`, `service` (`install\|uninstall\|status\|start\|stop\|restart`), `adr stamp` (without `--db`), `adr supersede --file` (without `--db`), `adr add\|lint\|audit`, `rules lint`, `rules pack verify`, all `--self-test` flags, `hook-agy pre-invocation\|pre-tool-use`, `hook-claude user-prompt-submit\|pre-tool-use`, `hook-cursor before-prompt\|before-shell\|pre-tool-use`, `hook-opencode pre-invocation\|pre-tool-use`, `hook-pi before-agent\|pre-tool-use`, `hook-gemini before-agent\|before-tool` |
| **`SqliteOnlyZeroModel`** | SQLite read/write allowed; **0 ML model weight loads** (zero tensor allocation). | `upgrade`, `grant` (`approve\|add\|review\|list\|revoke\|prune`), `audit verify\|export\|revisions`, `stats tokens\|quality`, `tui --snapshot\|--json`, `adr site`, `mcp-stdio` (zero-RAM stdio bridge + offline `cortex_request_access`) |
| **`LazyStatefulAllowed`** | Full SQLite + lazy single-load (`OnceLock`) neural embedding worker (`2 MiB` stacks) initialized only when required. | `serve`, `recall`, `status`, `init`, `bootstrap`, `calibrate --db <PATH>`, `decide`, `approve`, `reject`, `adr stamp --db`, `adr veto`, `adr supersede` (without `--file`, or with `--db`), `adr adopt\|revoke\|update`, `tui` (interactive), `ui`, `gc`, `relay serve`, `sync push\|pull\|shred`, `consolidate`, `export-rule`, `rules pack install`, `outbox`, `feedback`, `ingest-hook`, `eval`, `scip`, `critic`, `orchestrate`, `hook-agy stop`, `hook-claude stop`, `hook-cursor stop`, `hook-opencode stop`, `hook-pi stop`, `hook-gemini after-agent` |

> [!NOTE]
> `cortex calibrate` stays `StatelessZeroDb` by default (when `--db` is omitted) and escalates to `LazyStatefulAllowed` only when `--db <PATH>` is explicitly passed (`--personal --db` and `--personal --reset-axioms` fail closed with `EXIT 64`).

---

## 2. Complete CLI Command & Flag Reference (All 44 Top-Level Commands)

### 2.1 Memory Daemon, Health & Hybrid Retrieval (`serve`, `recall`, `status`, `mcp-stdio`)

#### `cortex serve`
Starts the `0600` `UDS` memory, `U-Gate`, and `SCIP` broker daemon (supports `launchd` and `systemd --user` socket activation). Honors `CORTEX_EMBEDDER=auto|neural|deterministic` (`EXIT 64` on invalid values); `HELLO` negotiates any known CORTEX `model_id` and returns `HelloAck.active_model_id`. Offloads heavy synchronous RPCs (`RecallContext`, `SteelmanChallenge`, `TeachRule`, `SocraticExplain`, `IngestTranscript`, and `RunScip`) off Tokio async worker threads onto bounded `tokio::task::spawn_blocking` (`max_blocking_threads = worker_threads.max(4) * 2`, `2 MiB` stacks, `DF-314-09`) with cooperative `shutdown_flag` process-group cancellation and a bounded `3s` Tokio runtime shutdown (`rt.shutdown_timeout(3s)`), keeping `Status`/`Shutdown`/`RequestAccess` and concurrent hook/MCP RPCs responsive during neural embedding or SCIP runs.
- **Flags:** `--socket <PATH>`, `--launchd-socket <KEY>`, `--systemd-notify`, `--db <PATH>`, `--code-db <PATH>`, `--workers <N=2>`, `--verify-local-endpoint`
```bash
cortex serve --workers 2 --verify-local-endpoint
```

#### `cortex recall`
Queries hybrid `BM25 + e5-small + 2-Hop Graph (weight 0.35) + RRF (k=60)` memory over `0600` `UDS` with calibrated neural E5 cosine floors (`0.84` vector with lower-median hubness filter / `0.835` FTS secondary / `0.84` revoked with `LRU-512` embedding cache), TR/EN-aware uniform-slot BPE token budgeting (`DEFAULT_HOOK_TOKEN_BUDGET = 1200` in hooks, `--token-budget <N=2048>` in CLI), and optional `--active-path` (non-destructive query-aware `path_globs` scoping: `1.25x` RRF boost for matched paths, explicit UID bypass, and up to `2` normatively pierced `0.65x` rescues), returning a trust-zone `<cortex_context_<nonce>>` XML envelope (query-guided `## Decision`-first distillation, `truncated="true"`, `omitted_clauses="N"`, `superseded_by`) or `--json`.
- **Positional Argument:** `<QUERY>`
- **Flags:** `--workspace <DIR>`, `--namespace <NS>`, `--token-budget <N=2048>`, `--active-path <REL_PATH>` *(repeatable)*, `--socket <PATH>`, `--json`, `--verify-local-endpoint`
```bash
cortex recall "SQLite physical delete and HITL approval rules" \
  --active-path crates/cortex-core/src/db/nodes.rs \
  --token-budget 1200 \
  --json
```

#### `cortex status`
Reports authenticated `cortex serve` health, active `model_id`, `embedder_mode` (`CORTEX_EMBEDDER`), `effective_model_id`, `passive U-Gate disabled (non-neural)` visibility whenever non-neural, `RCU` epoch, active grant summary, and workspace binding.
- **Flags:** `--workspace <DIR>`, `--socket <PATH>`, `--json`

#### `cortex mcp-stdio`
Zero-extra-RAM (`+0 MB`, `SqliteOnlyZeroModel`) `JSON-RPC 2.0` (`2024-11-05`) stdio MCP bridge forwarding tool calls to `cortex serve` and serving `prompts/list` & `prompts/get` (auto-detects newline-delimited and `Content-Length` framing). When the daemon is offline (`HookConnectError::DaemonOffline` strictly — never on `AuthOrProtocol`), `recall_context`, `cortex_steelman_challenge`, and `cortex_socratic_explain` degrade cleanly to stateless read-only fallback (`"offline_stateless": true`, zero disk SQLite/models, fail-closed `policy.lock.json` / `cloud_llm` / BOLA checks; `cortex_teach_rule` remains daemon-required, `DF-314-27`). On `BUILD_HASH_MISMATCH` (`DF-314-44`), preserves the immutable process-lifetime `BINARY_BUILD_HASH` (`OnceLock`), reports structured `data: { code, stale_side, action, hint }`, and flushes the error before exiting cleanly (`Ok(())`) strictly when `stale_side == "mcp_client"` (`on_disk != in_memory`) so IDE harnesses respawn the rebuilt binary automatically while staying alive for `stale_side == "daemon"` (`cortex service restart`).
- **Flags:** `--socket <PATH>`, `--workspace <DIR>`, `--verify-local-endpoint`

---

### 2.2 Constitution, Policy Ratchet, Epistemic Decisions, Team ADRs & Specs

#### `cortex init`
Initializes a repository workspace; supports OSS contributor setup (`--contributor` / `--oss-contributor`), governance templates (`--template <strict|balanced|startup>` — `PolicyControls::from_template(Strict|Balanced)` emits empty `rule_severities` so templates never hardcode dead unprovided rule IDs), hierarchical ratchets (`--parent-policy <PATH>`), opt-in Tier-3 host and local Git posture flags (`--external-host`, `--git-local-write`, `ADR-0020`/`ADR-0021`), and `BLAKE3`-sealed `policy.lock.json` v1.3 generation (`--write-policy-lock`, preserving verified controls/floor and rejecting weakening a preserved lock without `--force-reset-policy` [`EXIT 78`]; reports active Tier 1–3 and Git posture plus `/dev/tty` `cortex policy` configurability; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).
- **Flags:** `--contributor`, `--oss-contributor`, `--template <strict|balanced|startup>`, `--parent-policy <PATH>`, `--write-policy-lock`, `--force-reset-policy`, `--external-host <hands-off|readonly-allowed|strict-grant-required>`, `--git-local-write <workspace-allowed|grant-required>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex init --contributor
cortex init --template balanced --parent-policy ../org-policy.yaml --external-host readonly-allowed --git-local-write workspace-allowed --write-policy-lock --json
```

#### `cortex policy` (`show`, `verify`, `reseal`, `protect`, `relax-default`, `ci-block-tier2a`, `external-host`, `git-local-write`, `sign`) (`StatelessZeroDb`)
Human-only (`/dev/tty`; unconditionally blocked with `EXIT 78` in agent/subagent shells) manager for `policy.lock.json` v1.3 custom repository path tiers (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`), Tier-3 external host posture (`external_host_policy`, `ADR-0020`), local reversible Git posture (`git_local_write_policy`, `ADR-0021`), and `parent_controls_floor`. Weakening operations (`protect remove`, `relax-default add`, `ci-block-tier2a off`, and `external-host` / `git-local-write` relaxations where `new.rank() < prev.rank()`) validate `parent_controls_floor` / `--parent-policy` fail-closed (`EXIT 78`) before requiring a physical `/dev/tty` 4-digit PIN (plus Ed25519 SSHSIG `--sign-key` whenever `_genesis/maintainers.toml` is present; strengthening requires zero PIN). For schema details, solo baseline semantics, and CI rollout order, see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) and [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md).
- **Subcommands & Flags:**
  - `cortex policy show [--workspace <DIR>] [--json]`: Display verified `policy.lock.json` effective controls, active Tier 1–3 `external_host_policy` & `git_local_write_policy` posture (or unlocked workspace defaults), custom path tiers, and `parent_controls_floor`.
  - `cortex policy verify [--parent-policy <PATH>] [--workspace <DIR>] [--json]`: Verify digests (`v1.1`/`v1.2`/`v1.3`), `V1_3_SMUGGLE_KEYS` anti-smuggling invariants, `required_axiom_ids`, and optional `--parent-policy` floor (`EXIT 78` on tamper/drift).
  - `cortex policy reseal [--parent-policy <PATH>] [--workspace <DIR>] [--json]`: Re-compute digests and re-seal `policy.lock.json` as `v1.3`, preserving `effective_controls`, `hierarchy`, and `parent_controls_floor` (materializing absent v1.3 posture fields on legacy `v1.0`–`v1.2` upgrades fail-closed as `strict_grant_required` / `grant_required` in both `effective_controls` and `parent_controls_floor`).
  - `cortex policy protect <add|remove> <GLOB> --tier <1|2a> [--parent-policy <PATH>] [--sign-key <PATH>] [--base <REV>] [--init-baseline <STR>] [--workspace <DIR>] [--json]`: Add or remove a repo-relative custom Tier-1 or Tier-2A glob (`remove` requires `/dev/tty` PIN; cannot weaken below `parent_controls_floor`).
  - `cortex policy relax-default <add|remove> <GLOB> [--parent-policy <PATH>] [--sign-key <PATH>] [--base <REV>] [--init-baseline <STR>] [--workspace <DIR>] [--json]`: Relax or restore a root-anchored non-`cortex-ci.yml` `.github/workflows/**` glob (`add` requires `/dev/tty` PIN; never relaxes Tier-1 invariants).
  - `cortex policy ci-block-tier2a <on|off> [--parent-policy <PATH>] [--sign-key <PATH>] [--base <REV>] [--init-baseline <STR>] [--workspace <DIR>] [--json]`: Toggle whether `cortex ci-check` blocks custom Tier-2A PRs (`EXIT 78`) vs. emitting `CORTEX-CUSTOM-TIER2A-AUDIT` SARIF notes (`off` requires `/dev/tty` PIN; `orchestrate` always quarantines custom Tier-2A edits).
  - `cortex policy external-host <hands-off|readonly-allowed|strict-grant-required> [--parent-policy <PATH>] [--sign-key <PATH>] [--base <REV>] [--init-baseline <STR>] [--workspace <DIR>] [--json]`: Set Tier-3 external non-secret host path posture (`ADR-0020`; monotonic order `hands_off < readonly_allowed < strict_grant_required`; relaxing checks `parent_controls_floor` and requires `/dev/tty` 4-digit PIN).
  - `cortex policy git-local-write <workspace-allowed|grant-required> [--parent-policy <PATH>] [--sign-key <PATH>] [--base <REV>] [--init-baseline <STR>] [--workspace <DIR>] [--json]`: Set bounded local reversible Git write posture (`ADR-0021`; monotonic order `workspace_allowed < grant_required`; relaxing checks `parent_controls_floor` and requires `/dev/tty` 4-digit PIN).
  - `cortex policy sign --base <REV> --sign-key <PATH> [--workspace <DIR>] [--json]`: Append a deduplicated Ed25519 SSHSIG maintainer co-signature (`cortex-policy-ratchet-v1`) into `policy.lock.json.sigs`.
```bash
cortex policy show --json
cortex policy protect add 'billing/**' --tier 1
cortex policy protect add 'migrations/**' --tier 2a
cortex policy relax-default add '.github/workflows/docs-preview.yml'
cortex policy ci-block-tier2a on
cortex policy external-host readonly-allowed
cortex policy git-local-write grant-required
cortex policy verify --json
```

#### `cortex calibrate`
Answers the `12` senior engineering dilemmas (`DIL-01..DIL-12`) interactively or deterministically to write either a personal workstation ZPD overlay (`--personal` -> `$CORTEX_HOME/profile.yaml`, `0600`) or the repository constitution (`--project` -> `<workspace>/_genesis/constitution.yaml`). Stays `StatelessZeroDb` by default (escalating to `LazyStatefulAllowed` only when `--db <PATH>` is passed; `--personal --db` and `--personal --reset-axioms` fail closed). Always preserves existing `scip_sensitivity` unconditionally across re-calibrations, and preserves existing `project_id`, `axioms`, and `guardian_watch` by default with an explicit preservation notice unless `--reset-axioms` is passed (keeping the team-repo `--project --force` + `/dev/tty` PIN guard intact whenever `_genesis/maintainers.toml` or `policy.lock.json` exists). Passing optional `--db <PATH>` performs verified immediate SQLite/`RcuIndex` axiom sync (failing closed if `policy.lock.json` is drifted pending `cortex policy reseal`), complementing `cortex serve`'s verified constitution hot-sync.
- **Flags:** `--workspace <DIR>`, `--defaults`, `--answers <A,B,...>`, `--personal`, `--project`, `--force`, `--reset-axioms`, `--db <PATH>`, `--cortex-home <DIR>`
```bash
# Individual developer personal ZPD & language overlay (never touches repo constitution)
cortex calibrate --personal --answers 'A,A,A,A,A,A,A,A,A,A,A,A'

# Explicit team constitution update replacing axioms/guardians and syncing SQLite (preserving scip_sensitivity)
cortex calibrate --project --force --reset-axioms --db ~/.cortex/cortex.sqlite --answers 'A,A,A,A,A,A,A,A,A,A,A,A'
```

#### `cortex decide`
Records a `HUMAN_VERIFIED` architectural decision directly in `cortex.sqlite` after physical `/dev/tty` 4-digit PIN verification (blocked in `CORTEX_ORIGIN_TRACE_ID` subagent sessions). When `_genesis/maintainers.toml` is present, pass `--signer` with `--sign-key` (or `--sig` / `--sig-file`) to sign `cortex-hitl-decide-v1` (see [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md)). For Git Markdown ADRs, prefer single-step `cortex adr stamp --staged --db ~/.cortex/cortex.sqlite`; pass `cortex decide --uid ADR-XXXX` only when stamping without `--db` or recording a non-Markdown decision.
- **Required Flags:** `--title <STR>`, `--body <STR>`
- **Optional Flags:** `--reversibility <two_way_door|one_way_door>` (default: `two_way_door`), `--sensitivity <local_only|shareable|public>` (default: **`local_only`** — fail-closed), `--uid <UID>`, `--namespace <NS>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR>`, `--sig-file <PATH>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex decide \
  --uid ADR-0005 \
  --title 'Mandatory Idempotency Keys for Payment Webhooks' \
  --body 'All payment webhook handlers must validate Idempotency-Key before mutating ledger rows.' \
  --reversibility one_way_door \
  --sensitivity shareable \
  --signer alice-sec \
  --sign-key ~/.ssh/id_ed25519 \
  --json
```

#### `cortex approve` & `cortex reject`
Approves or rejects a queued HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`, `DEMOTE`, `MODIFY_CONSTITUTIONAL`) atomically after `/dev/tty` 4-digit PIN verification (plus SSHSIG `--sig`/`--sign-key` & raise-only M-of-N `--quorum <M>` whenever `_genesis/maintainers.toml` is present). `--supersede <UID>` atomically deprecates an existing same-namespace `ACTIVE + HUMAN_VERIFIED` rule (`CONSTITUTIONAL` nodes remain strictly immune) and syncs live into `cortex serve` with zero restart.
- **`cortex approve <MUTATION_ID>` Flags:** `--reviewer <STR=local_human_cli>`, `--sig <ARMOR_OR_PATH>`, `--sign-key <PATH>`, `--quorum <M>`, `--note <STR>`, `--sensitivity <local_only|shareable|public>` (default: **`local_only`** — fail-closed), `--supersede <UID>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
- **`cortex reject <MUTATION_ID>` Flags:** `--reviewer <STR=local_human_cli>`, `--reason <STR>` *(required)*, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR>`, `--sig-file <PATH>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex approve mut_019a8c4e7f --reviewer 'burak' --sign-key ~/.ssh/id_ed25519 --quorum 2 --supersede RULE-OLD-01 --note 'Approved in architecture review' --sensitivity shareable --json
cortex reject mut_019a8c4e80 --reviewer 'alice-sec' --signer 'alice-sec' --sign-key ~/.ssh/id_ed25519 --reason 'Speculative one-off experiment' --json
```

#### `cortex adr` (`stamp`, `veto`, `supersede`, `adopt`, `revoke`, `add`, `lint`, `update`, `audit`, `site`)
Manages Markdown ADRs (`docs/adr/*.md`, `_cortex/decisions/*.md`), `_cortex/adr.lock`, and zero-CDN static ADR portals with `O_NOFOLLOW`, partial-staging guards, `/dev/tty` PIN verification, and multi-sig Ed25519/SSHSIG (`cortex_sigs`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)):
- `cortex adr stamp --staged [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--db <PATH>]`: Stamps canonical digests for staged ADRs and co-signs idempotently into `cortex_sigs` (clears stale signatures on content/bound-frontmatter edit). Passing `--db ~/.cortex/cortex.sqlite` (`cortex adr stamp --staged --db ~/.cortex/cortex.sqlite`) completes single-step sealing — stamping the staged Markdown file **and** synchronizing `HUMAN_VERIFIED` state into SQLite + `snapshot.bin` automatically under one `/dev/tty` PIN (`cortex decide --uid ADR-XXXX` is only needed when stamping without `--db` or recording a non-Markdown decision).
- `cortex adr veto [<TARGET> | --staged] --signer <ID> --sign-key <PATH> [--reason <STR>] [--workspace <DIR>] [--json]`: Signs and records a domain-separated Git ADR veto (`cortex-adr-veto-v1`).
- `cortex adr supersede <OLD_UID> --by <NEW_UID> [--file <PATH>] [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--db <PATH>] [--json]`: Records an ADR supersession in frontmatter `supersedes:` and/or SQLite `SUPERSEDES` edges with cross-domain RBAC conjunction.
- `cortex adr adopt <UID> [--sensitivity <local_only|shareable|public>] [--workspace <DIR>] [--db <PATH>] [--json]`: Promotes an external `PROVISIONAL` ADR to `HUMAN_VERIFIED` after `/dev/tty` PIN & authority checks (default `--sensitivity`: **`local_only`**).
- `cortex adr revoke <UID> --reason <STR> [--workspace <DIR>] [--db <PATH>] [--json]`: Transitions an obsolete ADR to `DEPRECATED` (never physically deleted).
- `cortex adr add <SOURCE> [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Imports an external ADR path or shallow Git URL under `PROVISIONAL` quarantine (`<= 64 KiB`, strips untrusted stamps/sigs, updates `_cortex/adr.lock`).
- `cortex adr lint [<PATH=docs/adr>] [--json]`: Statically lints ADR Markdown files, separating blocking `[ERROR]` findings (`EXIT 1`) from non-blocking `[WARN]` hygiene findings (`EXIT 0`). **Agent-callable `ReadOnlySafe` linter (`ADR-0022`):** permitted in agent shells for workspace-confined paths with zero shell interpolation or file redirection.
- `cortex adr update [--uid <UID>] [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Refreshes external ADRs tracked in `_cortex/adr.lock` under `PROVISIONAL` quarantine.
- `cortex adr audit [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Verifies locked ADRs against `_cortex/adr.lock` `BLAKE3` digests and lint checks (`EXIT 78` on tamper). When `_cortex/adr.lock` is missing, emits `EXIT 64` with an explicit hint that `_cortex/adr.lock` is created only for external ADRs imported via `cortex adr add` and points local ADR linting to `cortex adr lint docs/adr`. **Agent-callable `ReadOnlySafe` linter (`ADR-0022`):** permitted in agent shells on the default workspace lockfile/dir (forbidding `--lockfile`/`--dest-dir` and shell interpolation/redirection).
- `cortex adr site [--out <DIR=target/cortex-portal>] [--workspace <DIR>] [--db <PATH>] [--json]`: Builds a zero-server, zero-CDN static HTML/JSON ADR & constitution portal (fail-closed `local_only` exclusion).
```bash
cortex adr lint docs/adr
git add docs/adr/ADR-0005-payments.md && cortex adr stamp --staged --db ~/.cortex/cortex.sqlite
cortex adr veto docs/adr/ADR-0005-payments.md --signer 'alice-sec' --sign-key ~/.ssh/id_ed25519 --reason 'Missing tenant isolation proof'
cortex adr supersede ADR-0004 --by ADR-0005 --file docs/adr/ADR-0005-payments.md
```

#### `cortex spec to-adr` & `cortex devcontainer init`
- `cortex spec to-adr <SPEC_MD> [--uid <UID>] [--out-dir <DIR=docs/adr>] [--path-glob <GLOB>...] [--json]`: Parses EARS clauses (`Ubiquitous`, `EventDriven`, `StateDriven`, `UnwantedBehavior`, `OptionalFeature`) from a Markdown spec and emits a `lint_adr_markdown`-compliant `PROVISIONAL` ADR (`0` errors, `0` warnings: `## Context`, `## Decision`, `## Alternatives Considered`, `## Consequences`, plus `## Steelman Coverage` for `OneWayDoor`, plain `- **REQ-XX**` bullets without `- [ ]` checkboxes), inferring `reversibility` language-agnostically from on-disk `_genesis/constitution.yaml` (stopping at `.git`) and propagating `verify_policy_lock_nofollow` + `check_required_axioms` fail-closed (`ADR-0003`, `DF-314-33`).
- `cortex devcontainer init [--out-dir <DIR>] [--dry-run] [--json]`: Generates hardened non-root (`UID 1000`, `CORTEX_EGRESS_MODE=strictly_local`, read-only `.cortex` mount) `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile.scip` templates via `O_NOFOLLOW`.

#### `cortex export-rule`, `cortex rules` (`lint`, `pack verify|install`), `cortex outbox`, `cortex feedback`
- `cortex export-rule <UID> [--out <PATH>] [--workspace <DIR>] [--db <PATH>] [--json]`: Exports a verified decision or rule into a shareable `.cortex/rules/<slug>.yml` (with a compiling non-wildcard `cortex_rule_placeholder_replace_me()` scaffold and shared multi-doc `policy.lock.json` severity validation, `DF-314-37`) or `docs/adr/<uid>.md` artifact.
- `cortex rules lint [--workspace <DIR>] [--rules-dir <DIR>] [--json]`: Recursively validates `.cortex/rules/**` (`O_NOFOLLOW`, fail-closed on symlinks, depth `<= 8`, cap `<= 512`) for syntax, duplicate IDs, `ast-grep-core` pattern compilation (including explicit fail-closed TSX variant compilation errors), locked `policy.lock.json` `rule_severities` floors, and Tier 2 targets. **Agent-callable `ReadOnlySafe` linter (`ADR-0022`):** permitted in agent shells against default workspace `.cortex/rules` (forbidding `--rules-dir` and shell interpolation/redirection).
- `cortex rules pack verify <PACK> [--workspace <DIR>] [--require-signature | --allow-unsigned] [--json]`: Stateless (`StatelessZeroDb`) verifier for rule & ADR cartridges (`<= 512 KiB`, requires active maintainer signature by default unless `--allow-unsigned`, runs in-process `ast-grep-core` on `must_catch`/`must_pass`, lints bundled ADRs). **Agent-callable `ReadOnlySafe` linter (`ADR-0022`):** permitted in agent shells for workspace-confined pack paths with zero shell interpolation or file redirection.
- `cortex rules pack install <PACK> [--workspace <DIR>] [--rules-dir <DIR>] [--adr-dir <DIR>] [--require-signature | --allow-unsigned] [--force] [--json]`: Verifies and atomically installs rules into `.cortex/rules/`, quarantines bundled ADRs as `PROVISIONAL` under `_cortex/decisions/`, and writes `_cortex/pack-receipt.json` (`--force` requires `/dev/tty` PIN; `EXIT 78` in subagent sessions).
- `cortex outbox list [--status <PENDING|PROCESSING|COMPLETED|FAILED|all>] [--limit <N=50>] [--workspace <DIR>] [--db <PATH>] [--json]` & `cortex outbox resolve <OUTBOX_ID> [--status <COMPLETED|FAILED>] [--note <STR>] [--workspace <DIR>] [--db <PATH>] [--json]`: Inspects or resolves legacy `outbox_queue` items (dormant since `v3.9.0` with `pending_hitl_mutations` as sole HITL SSOT; `resolve` routes promotions through shared `db/promote_tx.rs`).
- `cortex feedback [<UID>] [--from-sarif <SARIF_PATH>] [--useful|--noisy] [--note <STR>] [--workspace <DIR>] [--db <PATH>] [--json]`: Records direct retrieval feedback or ingests dismissed/flagged `SARIF 2.1.0` findings into `PROVISIONAL` rule candidates.

#### `cortex ingest-hook`
Routes single utterances, `.jsonl` / `.json` transcripts across all 6 harness formats (`ADR-0016`, strict `User`-only turns), or read-only `.md` files through the negation-safe `U-Gate v2` pipeline (`ADR-0015`, failing closed with `0` writes on passive harvesting when genuine `multilingual-e5-small` is unavailable; see [Architecture & Internal Mechanics](./architecture-and-internals.md)).
- **Flags:** `--text <STR>`, `--lang <ISO>` *(DEPRECATED since `v3.9.0` — deprecation-warning no-op; scheduled for removal in `v4.0.0`)*, `--md <PATH>`, `--transcript <PATH>`, `--conversation-id <ID>`, `--workspace <DIR>`, `--db <PATH>`, `--socket <PATH>`, `--origin-trace-id <ID>`, `--json`

---

### 2.3 Multi-Harness Bootstrap & Lifecycle Hooks

#### `cortex bootstrap`
Materializes `O_NOFOLLOW`-verified native harness layouts, universal root `AGENTS.md` (`<= 2.4 KB`), 3 progressive-disclosure `SKILL.md` bundles, and optional workstation-local managed `.git/hooks/{pre-commit,pre-push}` scripts, recording your `bootstrap_profile` (`lean_profile`, `oss_contributor`) in `.cortex/managed.lock.json` (strictly excluding `.git/hooks/*` per `ADR-0023` so `--git-hooks` leaves tracked manifests clean) and any workstation-local binary pin in `0600` `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json` so subsequent `cortex upgrade` runs preserve your configuration automatically. Re-running `cortex bootstrap` preserves reconciled Category B/C customized files by default unless explicit `--force` is passed (for per-harness layout details, see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md)).
- **Flags:**
  - `--target <antigravity|claude|cursor|opencode|pi|all|gemini-legacy>` *(default: `antigravity`; `all` targets the 5 first-class harnesses; `gemini-legacy` is isolated)*
  - `--pin-bin [PATH]` *(workstation-scoped: pins the active `cortex` binary automatically when passed bare, or an explicit non-workspace `<PATH>`, persisted in `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`)*
  - `--no-pin-bin` *(clears any workstation-local `pin_bin` preference and keeps generated harness configs `PATH`-resolved `"cortex"` for shared team repositories)*
  - `--oss-contributor` *(configures zero-friction POSIX contributor hook mode)*
  - `--no-oss-contributor` *(disables contributor hook mode and restores standard full-daemon hooks)*
  - `--profile <default|lean>` *(default enables proactive Socratic coaching; `lean` trims directive prompts)*
  - `--git-hooks` *(installs workstation-local managed `0755` `.git/hooks/pre-commit` and `pre-push` — including symlink-free linked `git worktree` common-hooks resolution — without mutating `.cortex/managed.lock.json` per `ADR-0023`; refuses to clobber foreign custom hooks unless `--force-git-hooks` is passed)*
  - `--force-git-hooks` *(overwrites existing non-CORTEX `.git/hooks/pre-commit` and `pre-push` when combined with `--git-hooks`)*
  - `--force` *(overwrites reconciled Category B/C customized managed files instead of preserving them)*
  - `--workspace <DIR>`, `--cortex-home <DIR>`, `--db <PATH>`

#### Harness Hook Bridges (`hook-agy`, `hook-claude`, `hook-cursor`, `hook-opencode`, `hook-pi`, `hook-gemini`)
All hook bridges read JSON from `stdin` and return pure single-line JSON on `stdout` (`--self-test`, `--socket <PATH>`, `--db <PATH>`):

| Command | Event Arguments (`<EVENT>`) | Target Harness |
| :--- | :--- | :--- |
| `cortex hook-agy` | `pre-invocation` \| `pre-tool-use` \| `stop` | Google Antigravity (`agy` CLI / IDE / 2.0) |
| `cortex hook-claude` | `user-prompt-submit` \| `pre-tool-use` \| `stop` | Claude Code (`claude`) |
| `cortex hook-cursor` | `before-prompt` \| `before-shell` \| `pre-tool-use` \| `stop` | Cursor (`cursor`) |
| `cortex hook-opencode` | `pre-invocation` \| `pre-tool-use` \| `stop` | OpenCode (`opencode`) |
| `cortex hook-pi` | `before-agent` \| `pre-tool-use` \| `stop` | Pi Coding Agent (`pi`) |
| `cortex hook-gemini` | `before-agent` \| `before-tool` \| `after-agent` | Enterprise Gemini Legacy (`--target gemini-legacy`) |

---

### 2.4 Code Graph, Semantic Critic & Rule Synthesis (`scip`, `critic`, `synthesize-rule`)

- **`cortex scip [index|ingest]`:** Runs ecosystem-managed language indexers (`rust-analyzer`, `scip-typescript`, `scip-python`, `scip-go`) resolved from sanitized host `PATH` inside secret-protected OS sandboxes (`macOS Seatbelt Mode A` or `Linux bwrap + OverlayFS`) and populates `cortex_code.sqlite` + `scip_symbols_fts`. Default full-workspace `cortex scip index` runs (when `--cmd` is omitted) fail closed (`sandbox_failed`, exit `1`) if the indexer exits `0` without producing `index.scip`, and prune deleted/absent workspace files atomically via static SQL (`scip_prune`, guarded against empty snapshots), while manual `cortex scip ingest` remains additive for sharded/partial inputs. Strictly brokered `cortex scip [index]` with safe literal flags (`--offline`, `--force`, `--json`) is permitted in agent shells, while `ingest` and all override flags (`--cmd`, `--direct`, `--profile`, `--sensitivity`, `--timeout`, `--socket`, `--cortex-home`, etc.) remain blocked (`EXIT 78`). When a default non-custom run exits `127` (or a `rustup` `rust-analyzer` proxy exits non-zero reporting an uninstalled component), appends a single-line ecosystem installation hint to `stderr`. `--timeout <SECS>` bounds indexing (`1..=1800` for verified humans, default `180`; subagents capped at `<= 180`; client RPC timeout scales to `effective + 15s`). `--sensitivity <local-only|shareable|public>` (`ADR-0013`) is strictly tightening-only relative to the Tier-1 `_genesis/constitution.yaml` `scip_sensitivity` ceiling (default `local_only`; overridden to `local_only` when `policy.lock.json` locks `egress_mode: "strictly_local"`; relaxing above ceiling or subagent escalation fails closed with `EXIT 78` / `PERMISSION_DENIED`). `--cortex-home <DIR>` isolates the entire local runtime (DB, code DB, models, and default brokered UDS socket) without touching `~/.cortex`. For install commands and sandbox contracts, see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md). Flags: `--workspace`, `--socket`, `--direct`, `--code-db`, `--cortex-home`, `--profile`, `--linux-sandbox-script`, `--cmd`, `--scip-file`, `--timeout <SECS>`, `--sensitivity <local-only|shareable|public>`, `--force`, `--ci-ephemeral`, `--offline`, `--json`.
- **`cortex critic`:** Activates up to `2` `.cortex-pack/*.pack` domain cartridges via bounded SCIP neighbor tags (matching short `<= 4`-char tags strictly on delimiter/camelCase word boundaries, `DF-314-40`) and filters `3-Hop` Chess Critic candidates (`falsifiable_if` non-empty, `confidence >= 0.75`); defaults fail-closed to `egress_mode = "cloud_llm"` (`ADR-0022`, hiding `local_only` SCIP symbols unless verified local). `--synthesize-rule` validates drafts against real workspace clean files and multi-doc locked severities, exiting `1` on gate rejection and `78` in subagent sessions (`DF-314-37`). Agent shells allow read-only `critic` invocations while forbidding `--synthesize-rule`, `--packs-dir`, and out-of-workspace path operands. Flags: `--files`, `--diff`, `--packs-dir`, `--candidates-json`, `--synthesize-rule`, `--workspace`, `--db`, `--code-db`, `--json`.
- **`cortex synthesize-rule`:** Executes hardened Blind Dual-Agent in-process `ast-grep-core` synthesis (`DF-314-37`: ASCII case-insensitive `generator_id != tester_id`, recursive structural YAML blind-wall extraction across `pattern`/`regex`/`kind`, tree-sitter `ERROR` rejection, matched-subtree-only `>= 3` distinct AST diversity hashing, rule `files:`/`ignores:` on clean files, full ancestor `O_NOFOLLOW`, and human non-subagent enforcement `EXIT 78`). Flags: `[<BUNDLE_POS>]`, `--bundle`, `--rule-yaml`, `--description`, `--generator-id`, `--tester-id`, `--must-catch`, `--must-pass`, `--clean-dir`, `--out-dir`, `--no-stage`, `--workspace`, `--json`.

---

### 2.5 Stateless PR Gate, Meta-Harness, Toolchain, Grants, Upgrade, Service, Doctor & Eval

- **`cortex ci-check` (`StatelessZeroDb`):** Two-tier stateless (`< 120 MB` RSS) PR gate (`Tier 1`: `git cat-file --batch` enforcing `MAX_RULES_FILES_CAP = 512`, `MAX_POLICY_DIR_DEPTH = 8`, and symlink mode `120000` rejection [`DF-314-39`], severity filtering separating advisory findings [`warning`/`info`/`note`/`hint` -> `tier1_advisory_violations` + stderr `WARNING:` + SARIF `warning`/`note` with `EXIT 0` and no `Stop` loop unless elevated by `policy.lock.json`] from blocking findings [`error`/`block`/`deny` + synthetic fail-closed findings -> `tier1_blocking_violations` + `EXIT 1`], `"note"`/`"hint"` rank-`1` parity in `severity_rank_fail_closed`, `policy.lock.json` `rule_severities` monotone floors applied to Tier-1 rules across unborn-`HEAD`, diff, and `HEAD ∪ worktree` snapshot evaluation — with local `HEAD..HEAD` worktree `pre-commit` matching-rules-tree validation preserving strict PR `--base` isolation [`DF-314-46`], explicit fail-closed TSX variant compilation errors, tree-sitter CST `4`-rule AST rename reconciliation with Rust lifetime/Python triple-quote & Rule-3 multiset sink escalation plus block-scoped Express `router.use` route-guard diff [`DF-314-36`], `HEAD ∪ worktree` `policy.lock.json` v1.1..v1.3 ratchet & custom path tiers [`PolicyControls::from_template(Strict|Balanced)` emits empty `rule_severities` with no dead unprovided rule IDs], and language-aware suppression scanning [`DF-314-38`]; `Tier 2`: `RISK-019-SCIP` `<= 5`-hop reachability, sharded protobuf `.scip` / `.json` merging [strictly `StatelessZeroDb` — `.sqlite`/`.sqlite3`/`.db` extensions and SQLite magic headers rejected with `EXIT 64`] & `write_sarif_checked` `SARIF 2.1.0` [`ADR-0022`]; see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md)). Flags: `--tier <1|2>`, `--base`, `--head`, `--head-tree`, `--policy-dir`, `--rename-map`, `--max-fanout-files <N=200>`, `--min-ast-nodes <N=15>`, `--min-normalized-tokens <N=25>`, `--base-scip`, `--base-scip-shard` *(repeatable)*, `--head-scip`, `--head-scip-shard` *(repeatable)*, `--no-ignore`, `--policy-approved`, `--suppression-approved`, `--sarif-out`, `--ci-ephemeral`, `--offline`, `--skip-worktree-ignored-probe`, `--workspace`, `--json`.
- **`cortex orchestrate`:** Runs subagent commands (`--runner <srt|container-use>`; `direct-test` is test-only behind `--features unsafe-direct-test`) under `0400` `srt` or `UID 1000` `container-use` isolation with temporary `GIT_INDEX_FILE` verification, custom Tier-2A quarantine barrier, optional `--worktree`, `--from-sarif`, `--resume <TRACE_ID>`, default-on `--redact-secrets` / `--allow-secret-env`, and `--max-retries 2` circuit breaker (`EXIT 81`). Flags: `--runner`, `--cmd`, `--base`, `--worktree`, `--from-sarif`, `--resume <TRACE_ID>`, `--redact-secrets` *(default: true)*, `--allow-secret-env <KEY>` *(repeatable)*, `--base-scip`, `--head-scip`, `--max-retries <N=2>`, `--test-cmd`, `--workspace`, `--cortex-home`, `--srt-bin`, `--container-use-bin`, `--srt-settings`, `--origin-trace-id`, `--db`, `--candidate-utterance` *(repeatable)*, `--lang <ISO>` *(DEPRECATED since `v3.9.0`; removed in `v4.0.0`)*, `--json`.
- **`cortex toolchain install` (`StatelessZeroDb`, `ADR-0012`):** Model-only `SHA-256`-pinned artifact installer for `$CORTEX_HOME/models/<model_id>/`, defaulting to the compile-time embedded model-only `toolchains.lock.json` trust root (custom `--lockfile` overrides require `/dev/tty` 4-digit PIN; subagents blocked with `EXIT 78`; checksum or unpinned Linux `REPLACE_WITH_*` placeholder mismatches fail closed with `EXIT 74`). `--all` installs all model IDs declared in the active lockfile. Passing a SCIP indexer name (`rust-analyzer`, `scip-typescript`, `scip-python`, `scip-go`) or the hidden legacy `--archive` flag fails cleanly with **`EXIT 64`** and a single-line ecosystem install or `--from-dir` hint. Flags: `[<MODEL_ID>]`, `--all`, `--lockfile <PATH>`, `--platform <KEY>`, `--from-dir <DIR>` *(air-gapped; conflicts with hidden `--archive`)*, `--dest-root <DIR>`, `--json` *(hidden backward-compat aliases: `--include-models` no-op alias, `--archive <PATH>` -> `EXIT 64`)*.
- **`cortex grant <approve|add|review|list|revoke|prune>` (`SqliteOnlyZeroModel`):** Human-only (`/dev/tty` PIN; blocked in subagent sessions) scoped Tier-2 access grant manager (`BLAKE3_keyed` MAC, atomic `--once` consumption, `HEAD`-bound `Stop` receipts; for the 4-tier path model, see [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md)). Subcommand flags:
  - `approve <REQUEST_ID>`: `--once`, `--ttl <DUR>`, `--session [ID]`, `--permanent` *(alias `--standing`)*, `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--ack-secret-risk`, `--workspace <DIR>`, `--json`
  - `add`: `--path <PATH>` *(mutually exclusive with `--git-local`)*, `--mode <read|write>`, `--recursive`, `--git-local <ACTIONS>`, `--once`, `--ttl <DUR>`, `--session [ID]`, `--permanent` *(alias `--standing`)*, `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--ack-secret-risk`, `--reason <STR>`, `--workspace <DIR>`, `--json`
  - `review <GRANT_ID>`: `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--workspace <DIR>`, `--json`
  - `list`: `--pending`, `--expired`, `--workspace <DIR>`, `--json`
  - `revoke [<GRANT_ID>]`: `--all`, `--workspace <DIR>`, `--json`
  - `prune`: `--workspace <DIR>`, `--json`
- **`cortex upgrade` (`SqliteOnlyZeroModel`):** Non-destructive workspace template, `policy.lock.json`, and schema upgrade manager backed by `.cortex/managed.lock.json`, workstation-local `local_prefs.json`, out-of-tree `$CORTEX_HOME/upgrades/<ws_stem>/` backups (`MAX_RETAINED_BACKUPS = 5` plus active incomplete journal pin via `O_NOFOLLOW` retention; never touches legacy `.cortex/backups/`), and `bases/<sha256>` + strictly offline Git `<oid>` 3-way merge (`3-way` merge + byte-identical `--rollback`). Under `ADR-0023`, upgrades locally installed `# CORTEX-OS MANAGED HOOK` scripts independently without writing `.git/hooks/*` into `.cortex/managed.lock.json` and idempotently prunes legacy `.git/hooks/*` manifest entries. Preserves recorded `bootstrap_profile` (`--profile <default|lean>`, `--oss-contributor` / `--no-oss-contributor`) and host-local `--pin-bin` / `--no-pin-bin` automatically; skips SQLite backups on `0`-migration runs unless `--backup-db` is passed; retires deprecated pristine managed paths only after backing them up for byte-identical `--rollback` (detaching locally modified files as `UserDataPreserved` without deletion). `--resolve <REL_PATH>` paired with `--accept-local`, `--accept-merged`, or `--accept-template` reconciles `*.cortex-merge` sidecars under default-deny Category A/B/C validators (Category A security kernels accept `--accept-template` only; verified Category B/C customizations persist cleanly across future upgrades). `--restart-service` automates OS service stop -> upgrade/rollback -> start under one `/dev/tty` PIN, and explicit opt-in `--refresh-service-unit` (paired with `--restart-service`) atomically rewrites installed `launchd` / `systemd --user` units to the verified `O_NOFOLLOW` non-`/tmp` binary path between stop and start (cannot combine with `--adopt` or `--resolve`; `--dry-run --restart-service` has zero side effects). Flags: `--dry-run`, `--adopt`, `--rollback [BACKUP_ID]`, `--restart-service`, `--refresh-service-unit`, `--resolve <REL_PATH>`, `--accept-local`, `--accept-merged`, `--accept-template`, `--profile <default|lean>`, `--oss-contributor`, `--no-oss-contributor`, `--pin-bin [PATH]`, `--no-pin-bin`, `--backup-db`, `--confirm-major <VER>`, `--skip-db`, `--workspace`, `--cortex-home`, `--db`, `--socket`, `--json`.
- **`cortex service <install|uninstall|status|start|stop|restart>` (`StatelessZeroDb`):** Manages persistent OS-native background daemon activation (`launchd` / `systemd --user`; non-`--dry-run` mutating actions require human non-subagent `/dev/tty`). Per-subcommand flags:
  - `install`: `--dry-run`, `--cortex-home <DIR>`, `--socket <PATH>`, `--bin <PATH>`, `--json`
  - `uninstall`: `--dry-run`, `--cortex-home <DIR>`, `--json` *(no `--socket`)*
  - `status`: `--cortex-home <DIR>`, `--socket <PATH>`, `--json` *(no `--dry-run`)*
  - `start` / `stop` / `restart`: `--dry-run`, `--cortex-home <DIR>`, `--socket <PATH>`, `--json`
- **`cortex doctor` (`StatelessZeroDb`):** Strictly read-only preflight audit across `DOC-01..DOC-13` (`0` created files, `heavy_inits == 0`, honoring `CORTEX_EMBEDDER=auto|neural|deterministic` with zero ML weight loads; invalid `CORTEX_EMBEDDER` exits `64`). `DOC-04` adds a read-only `800 ms` UDS `HELLO` probe (`daemon_listening`, `build_hash_match`/`BUILD_HASH_MISMATCH`, `active_model_id` / non-neural fallback); `DOC-05` reports `scip_sensitivity` cloud visibility, zero-WAL `?immutable=1` SCIP index staleness (`scip_meta.commit_sha` vs `HEAD`), and active-target embedded lockfile `REPLACE_WITH_*` placeholders; `DOC-13` verifies `policy.lock.json` `v1.1..v1.3` and explicitly reports active `external_host_policy` & `git_local_write_policy` posture (keeping absent `policy.lock.json` `status: "ok"` / `EXIT 0` with unlocked defaults and optional `/dev/tty` `cortex policy reseal` / `cortex init --write-policy-lock` remediation, `DF-314-31`). For the complete `DOC-01..DOC-13` check matrix and remediation steps, see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md). Flags: `--workspace`, `--cortex-home`, `--socket`, `--json`.
- **`cortex eval` (`LazyStatefulAllowed`):** Runs quantitative legacy (exact `ADR-0015` `REINFORCE_ONLY` partition + `30/30` `stem_probes`, `DF-314-32`) + 6-Layer quality & security benchmarks (`recall-e2e` incl. `now_iso_opt` `<review_reminders>` & `<4`-doc cold-start, `27`-query `scip` + default sensitivity gating, `cognitive` incl. explicit simulated-score labeling + `DF-314-24`/`DF-314-25` checks, `guard-redteam` with 6-harness matcher & `>= 5`/harness red-team parity, `agent-ab`; paired with opt-in blind LLM runner [`scripts/eval-real-agent-ab.py`](../scripts/eval-real-agent-ab.py)) across explicit **`offline_smoke`** (zero-download deterministic/pread) vs. **`neural_semantic`** (SHA-256-verified `multilingual-e5-small`) `gate_profile`s (see [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) for acceptance thresholds).
  - Flags: `--suite <all|legacy|recall-e2e|scip|cognitive|guard-redteam|agent-ab>` *(default `all`)*, `--ugate-corpus <PATH>`, `--recall-corpus <PATH>`, `--pr-corpus <PATH>`, `--embedder <auto|neural|deterministic>` *(overrides `CORTEX_EMBEDDER`, default `auto`; invalid values exit `64`; `neural` fails closed on missing/corrupt weights with `EXIT 74` / `78`)*, `--json`.

---

### 2.6 Self-Hosted Relay, E2EE Team Sync, Audit Ledger, Memory Consolidation & Admin UI (`P1` / `P2`)

> [!NOTE]
> **Local-First & Open-Core Architectural Principle:** Multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting are permanently excluded from CORTEX-OS. `cortex relay serve`, `cortex ui`, and `cortex adr site` operate strictly as self-hosted or local-loopback components.

#### `cortex relay serve` & `cortex sync` (`push`, `pull`, `shred`)
- `cortex relay serve [--host <HOST=127.0.0.1>] [--port <PORT=7744>] [--db <PATH>] [--allow-non-loopback] [--token-file <PATH>] [--token <project_id=secret>...] [--json]`: Starts the self-hosted HTTP/1.1 `Cortex Relay` (`relay.sqlite`; non-loopback requires `--allow-non-loopback` + non-empty project tokens via `0600` `--token-file` or `CORTEX_RELAY_TOKENS`).
- `cortex sync push --relay <URL> --project-id <ID> [--token <TOK>] [--workspace <DIR>] [--db <PATH>] [--keyring <PATH>] [--key-id <KID>] [--uid <UID>] [--signer <ID>] [--sign-key <PATH>] [--veto] [--json]`: Pushes signed or `BLAKE3` E2EE `shareable`/`public` events (`local_only` forbidden; non-loopback requires `https://`; respects `strictly_local`; blocked in subagent sessions).
- `cortex sync pull --relay <URL> --project-id <ID> [--token <TOK>] [--workspace <DIR>] [--db <PATH>] [--keyring <PATH>] [--since <SEQ=0>] [--limit <N=100>] [--json]`: Pulls verified cursor events (`1..=500`), protects local `CONSTITUTIONAL` axioms, decrypts via DEK keyring, verifies M-of-N maintainer signatures, branches conflicts into `<uid>::conflict::<8hex>`, and re-embeds locally.
- `cortex sync shred --relay <URL> --project-id <ID> --key-id <KID> --uid <UID> [--token <TOK>] [--workspace <DIR>] [--keyring <PATH>] [--signer <ID>] [--sign-key <PATH>] [--veto] [--json]`: Publishes a signed/quorumed `RedactedTombstone` and crypto-shreds `--key-id` from the local `0600` DEK keyring strictly after remote `200 OK` ACK.

#### `cortex audit` (`verify`, `export`, `revisions`) & `cortex consolidate`
- `cortex audit verify [--events-db <PATH>] [--json]`: Zero-model (`SqliteOnlyZeroModel`) strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, `ADR-0022`) verifier checking the contiguous `BLAKE3` hash chain of `audit_ledger` in `events.sqlite` (`EXIT 78` on gap/tamper; agent-callable without `--events-db`).
- `cortex audit export --out <PATH> [--events-db <PATH>] [--limit <N>] [--json]`: Verifies the full `audit_ledger` chain before exporting SIEM-ready `0600` JSONL via `O_NOFOLLOW`.
- `cortex audit revisions [--workspace <DIR>] [--db <PATH>] [--entity-id <ID>] [--limit <N=100>] [--json]`: Zero-model (`SqliteOnlyZeroModel`) read-only inspection of `node_revisions` and `edge_revisions` scoped to the workspace namespace, redacting `title_or_relation`, `body_or_weight`, and `change_reason` on `local_only` rows (`ADR-0022`; agent-callable without `--db`/`--workspace`).
- `cortex consolidate [--workspace <DIR>] [--db <PATH>] [--threshold <F64=0.85>] [--stage] [--json]`: Prunes expired namespace-scoped Tier-2 `shadow_rule_candidates` (`> 14`-day TTL), detects semantic duplicates (`cosine >= threshold`), expired `review_horizon_days`, stale `PROVISIONAL` nodes (`> 30` days), and unpromoted shadow candidates; `--stage` queues `PENDING` items into `pending_hitl_mutations` (blocked with `EXIT 78` in subagent sessions).

#### `cortex tui`, `cortex ui`, `cortex stats` (`tokens`, `quality`) & `cortex gc`
- `cortex tui [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--days <N=30>] [--snapshot] [--json]`: 4-tab ANSI/Bidi-sanitized terminal governance dashboard (`HITL Queue`, `Memory & ADRs`, `Rules & Health`, `FinOps & Events`) with `/dev/tty` PIN approval/rejection (or zero-model `--snapshot`/`--json`).
- `cortex ui [--host <HOST=127.0.0.1>] [--port <PORT=7733>] [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--webauthn-store <PATH>]`: Loopback-only embedded web admin console authenticating all `/api/*` routes with memory-only `X-Cortex-CSRF`/Bearer tokens, excluding `local_only` nodes, and requiring bound WebAuthn Level 2 P-256 or `/dev/tty` PIN for HITL mutations.
- `cortex stats tokens [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--days <N=30>] [--json]`: Zero-model read-only FinOps token usage, `budget_utilization_pct`, delta deduplication savings, and estimated USD savings report.
- `cortex stats quality [--days <N=7>] [--metrics-file <PATH>] [--json]`: Zero-model (`SqliteOnlyZeroModel`) Layer 5 local telemetry summary reading `$CORTEX_HOME/metrics.jsonl` first up to `MAX_READ_METRICS_LINES = 50,000` and seamlessly backfilling remaining budget from rotated `metrics.jsonl.prev` (`O_NOFOLLOW | O_NONBLOCK` + regular-file `POLICY_TAMPER_DETECTED` checks on both files, `DF-314-32`; `0` cloud egress; debug builds skip default `$HOME/.cortex` unless `CORTEX_LOCAL_METRICS=1` or explicit non-default `CORTEX_HOME`, `DF-314-08`). Reports `pre_invocation` `outcome_kind` breakdowns (`emitted` [`active`/`scip_only`/`revoked_only`/`offline`/`mean_tok`], `fastpath_skipped`, `dedup_suppressed`, `ood_abstained`, `offline_fallback`, `ipc_error_or_timeout` with non-skipped IPC error rate), split `PreInvocation` overall / fastpath / real-recall p50 & p95 latencies, strict `truncated="true"` `active_truncated` rate, `PreToolUse` denials by rule ID & p95 latency, `Stop` violations, JSON-parsed 6-harness `stop_continue_calls` (`DF-314-27`), `stop_outcomes`, `stop_transcript_sync_outcomes` (`synced`, `skipped_stop_active`, `skipped_missing_workspace`, `skipped_missing_path`, `skipped_unverified_session`, `skipped_daemon_offline`, `error_or_timeout`), `stop_transcript_sync_accepted_total` (`DF-314-43`), `Stop` p95 latency, MCP tool calls, error rate & p50/p95 latencies, and 7 automated health alerts (`0` MCP calls, `> 5%` non-skipped IPC error rate, `> 50%` active truncation, `> 20%` `PreToolUse` denial rate, **`> 400 ms` recall p95** [`RECALL_P95_ALERT_THRESHOLD_MS = 400.0`, `DF-314-09`], `> 500 ms` `Stop` p95, `> 5%` MCP error rate).
- `cortex gc [--db <PATH>] [--events-db <PATH>] [--days <N=90>] [--json]`: Runs bounded `events.sqlite` retention cleanup (`90` days), `PRAGMA incremental_vacuum`, and FTS5 optimization while preserving cognitive nodes (`PHYSICAL_DELETE_FORBIDDEN`).

---

## 3. Canonical Exit Codes (`crates/cortex-cli/src/exit_codes.rs`)

| Exit Code | Symbolic Name (`CanonicalExitCode`) | Trigger Condition |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` (`Ok`) | All governance, verification, or orchestration steps succeeded. |
| `1` | `EXIT_CI_VIOLATION` (`CiViolation`) | `Tier 1` AST rule violation, `route-guard` regression, or `Tier 2` `RISK-019-SCIP` call-path violation detected. |
| `64` | `CORTEX_ERR_SHALLOW_REPO` / `CLI_USAGE_ERROR` | Shallow clone (missing `--base` commit objects), invalid CLI arguments / `CORTEX_EMBEDDER` value, or malformed plugin schema. |
| `65` | `CORTEX_ERR_NO_PROJECT_MARKER` | Supported project marker (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`) missing. |
| `71` | `XNU_NESTED_SEATBELT` | Nested macOS `sandbox-exec` rejected (route `cortex scip` through `launchd` `cortex serve` Mode A). |
| `74` | `CORTEX_ERR_CHECKSUM_MISMATCH` | Downloaded or installed neural model weight, tokenizer, or ORT dylib failed model-only `toolchains.lock.json` / `sha256.manifest` `SHA-256` verification (or encountered an unpinned `REPLACE_WITH_*` placeholder). |
| `76` | `CORTEX_ERR_IPC_PROTOCOL` | `0600` `UDS` protocol, `EUID` peer match, `ws_cap.token` auth failure, or `BUILD_HASH_MISMATCH` (surfaces daemon/client build versions & hash prefixes plus `cortex service restart` and IDE MCP server reload guidance without redundant daemon-start suffixes; on anchored `HELLO rejected (<code>):` mismatch (`BUILD_HASH_MISMATCH` / `VERSION_MISMATCH`), prompt hooks emit a session-deduped 1-line `stderr` notice and degrade gracefully to stateless Git snapshot fallback with `<policy_notice code="<code>" mode="stateless_fallback">`; `cortex status --json`, `cortex recall --json`, and `cortex scip --json` emit structured JSON errors). |
| `77` | `CORTEX_ERR_SANDBOX_UNAVAILABLE` | Required OS sandbox (`sandbox-exec`, `bwrap + OverlayFS`, `srt`, or `container-use`) missing/unusable, or SCIP indexer timeout (distinguished in `RunScipResponse` via `status: "timed_out"` and `timed_out: true`; compiled dependencies in `SCIP_TARGET_DIR` persist for warm re-runs with `--timeout <SECS>`). |
| `78` | `POLICY_TAMPER_DETECTED` | Unauthorized modification of protected paths, symlink/permission/unlisted-file model tamper, subagent governance bypass, or `policy.lock.json` / `audit_ledger` tamper. |
| `79` | `SUPPRESSION_BYPASS_REQUIRES_APPROVAL` | Newly added (`+` line) `// cortex-ignore` or `// ast-grep-ignore` without `--suppression-approved` (pure `.md`/`.markdown` files exempt). |
| `80` | `HITL_BYPASS_REVIEW` | Inline suppression added during `cortex orchestrate` subagent run; halted for human review. |
| `81` | `NEEDS_HUMAN_INTERVENTION` | `cortex orchestrate` exhausted `1 + max_retries` mechanical repair budget; circuit breaker tripped. |

---

## 4. Cognitive Exocortex MCP Tools & Workflow Prompts (`+0 MB` RAM)

`cortex mcp-stdio` exposes **5 MCP tools** and **5 MCP workflow prompts** (`prompts/list` & `prompts/get`), returning compact JSON payloads and advertising `"tools": { "listChanged": false }`, `"prompts": { "listChanged": false }`, and governance `instructions` in MCP `initialize`:

### 4.1 MCP Tools (`tools/list` & `tools/call`)

All 5 tools enforce **`additionalProperties: false` at runtime** inside `crates/cortex-cli/src/mcp_stdio/dispatch.rs` (rejecting unknown keys with `JSONRPC_INVALID_PARAMS`; `origin_trace_id` belongs strictly in JSON-RPC `params._meta`):

| MCP Tool | Parameters (`inputSchema` — required in **bold**) | Cognitive Role & Structured Response Guarantee |
| :--- | :--- | :--- |
| **`recall_context`** | **`query`** *(optional: `namespace`, `token_budget >= 64` [default `2048`], `active_paths` [workspace-relative paths, `maxItems: 32`])* | Queries weighted hybrid `RRF` memory (`graph = 0.35`, neural cosine floors `0.84` vector with lower-median hubness filter / `0.835` FTS secondary incl. `<4`-doc cold-start specificity & deterministic full-namespace DF [`DF-314-23`] / `0.84` revoked) + `U-Gate v2` `ChatterAck`-gated (`embedder.is_neural_e5()`), language-agnostic structural, `active_paths`-direct-lookup BM25 `SCIP` symbols (zero static per-language lexicons per `ADR-0008`; banning `local %`/`Local`/`Parameter` placeholders, synthetic Rust `crate` placeholders (`rust-analyzer ` / `scip-rust `, preserving non-Rust `Crate`/`crate` symbols), and synthetic `impl#[...]` `TypeAlias` duplicates, separating code-shaped tokens from mixed prose coherence & pruning unindexed scratch paths [`DF-314-03`], syntax-strict code-path test-intent & exact test-symbol gating, and respecting `ADR-0013` `cloud_llm` vs. `strictly_local` ceilings) with non-destructive query-aware `path_globs` scoping (`1.25x` RRF boost for matched paths, explicit UID bypass, and up to `2` normatively pierced `0.65x` rescues) and a bounded Step-1 standing workflow rules channel (`<= 2` compact unscoped `Rule` entries / `<= 180` BPE tokens, `DF-314-45`), returning trust-zone `<cortex_context_<nonce>>` XML (unified `bpe_budget` estimator, compact stripped SCIP descriptors [`DF-314-33`], query-guided `## Decision`-first distillation, uniform slot budgeting, `truncated="true"`, `omitted_clauses="N"`, `<= 20%` query-relevant `<revoked_decisions>` with `superseded_by`, `<active_grants>`, bounded `<code_symbols>`, and live production `<review_reminders>` [`DF-314-21`]), plus **`active_grants_count`** in `structuredContent` (degrading cleanly with `"offline_stateless": true` on `DaemonOffline`, `DF-314-27`). |
| **`cortex_steelman_challenge`** | **`decision_summary`**, **`reversibility`** *(explicitly required — `one_way_door` \| `two_way_door`)* *(optional: `namespace`, `changed_files` [workspace-relative paths, `maxItems: 64`])* | Generates an evidence-grounded counter-thesis (`steelman`) and blind spots (`exocortex_cognitive.rs::execute_steelman_challenge_for_paths`) forwarding `changed_files` into non-destructive `path_globs` recall, escalating `requires_explicit_rationale = true` whenever `reversibility == one_way_door` OR any matched `ConstitutionAxiom` is `one_way_door` OR any matched `guardian_watch` is `STRICT` (`DF-314-24`), using morphological + neural E5 (`>= 0.855`) matching with domain-agnostic generic-term/corpus-DF guards over `_genesis/constitution.yaml` axioms and `guardian_watch`, up to `2` matched active ADRs in `counter_thesis` (with non-duplicating monotonic rubric allocation across Slots 1–3 and query-guided `260`-byte briefs), relevance-matched revoked precedents (emitting `"Unanchored: ..."` when nothing matches), `.cortex-pack` routing (`MAX_ACTIVE_PACKS = 2` with non-evictable `STRICT` Security slot and short-tag word boundaries [`DF-314-40`]), and bounded SCIP multi-hop neighbors (`<= 150 ms`, governed by `ADR-0013`). Populates **`active_pack_ids`**, `dropped_pack_ids`, and **`pack_blind_spots`** (degrading cleanly with `"offline_stateless": true` on `DaemonOffline`, `DF-314-27`). |
| **`cortex_teach_rule`** | **`title`**, **`body`** *(optional: `reversibility` [default `two_way_door`], `namespace`, `supersedes_uid`, `polarity_hint` [`affirmative` \| `negative` \| `revocation`])* | **Primary rule-capture channel across all 6/6 harnesses** in any language (`DF-314-30`). Inherits workspace `Constitution::effective_review_horizon_days()`, stages natural-language rules in `cortex.sqlite` as `PROVISIONAL` + `local_only` (`draft_rule_path: null`), returns top-3 verified `related_candidates` above calibrated cosine floors (`0.84` E5 / `0.24` det, pre-filtering `local_only` from returned `cloud_llm` candidates while persisting full local matches in `pending_hitl_mutations.related_candidates_json`) plus additive `overlapping_axioms` for `Constitutional` collisions, opens a `PROMOTE_TEACH_RULE` HITL mutation ready for `cortex approve [--supersede <UID>]`, stays daemon-required, and is **blocked (`-32001`)** in subagent sessions. |
| **`cortex_socratic_explain`** | **`concept`** *(optional: `scip_symbol_opt`, `namespace`)* | **Enabled proactively by default** (disable directive prompting with `cortex bootstrap --profile lean`). Overlays personal `$CORTEX_HOME/profile.yaml` read-only per request in `cortex serve`, grounds explanations in up to top-3 recalled workspace ADRs + neural axiom matching (`exocortex_socratic.rs`, `DF-314-25`), routes ZPD by score margin (`best_growth_score > best_mastery_score`), returns additive `is_active_growth_topic`/`related_axioms`/`related_decisions` IPC fields alongside `code_anchors` (governed by `ADR-0013`), generates `SymbolKind`-aware EN/TR guiding questions honoring `preserve_english_terms`, `identity.profile`, and `MasteryEntry.level` (`DF-314-33`), and degrades cleanly with `"offline_stateless": true` on `DaemonOffline` (`DF-314-27`). |
| **`cortex_request_access`** | **`target`**, **`capability`** (`fs_read` \| `fs_write` \| `git_local_write`), **`reason`** (`maxLength: 200`) *(optional: `recursive` [default `false`, Tier-2A only], `suggested_duration`: `once` \| `15m` \| `1h` \| `session` [default `once`; never `permanent`])* | Stages a `PROVISIONAL` `ADR-0002` access request for a canonical Tier-2 path (single file only for Tier 2B) or safe local git actions (`add,commit,branch,stash`), returning the exact human `/dev/tty` `cortex grant approve <REQ_ID>` command. Rejects subagents, Tier-0 templates, and Tier-1 invariants immediately; never self-approves. |

### 4.2 MCP Workflow Prompts (`prompts/list` & `prompts/get`)

| Prompt Name | Arguments (`required` in bold) | Workflow Role |
| :--- | :--- | :--- |
| **`cortex-steelman`** | **`decision_summary`**, `reversibility` *(default: `one_way_door`)* | Runs a pre-decision `recall_context` + `cortex_steelman_challenge` sequence before irreversible architecture, schema, or trust-boundary changes. |
| **`cortex-teach-rule`** | **`rule_title`**, **`rule_body`** | Stages a persistent engineering rule in `PROVISIONAL` HITL quarantine via 6/6-harness primary MCP `cortex_teach_rule` and outputs the `/dev/tty` `cortex approve <MUTATION_ID> [--supersede <UID>]` handoff. |
| **`cortex-adr-draft`** | **`topic`**, `uid` *(default: `ADR-XXXX`)* | Drafts a `PROVISIONAL` ADR under `docs/adr/` after querying `recall_context` and `cortex_steelman_challenge`, preparing single-step human `cortex adr stamp --staged --db ~/.cortex/cortex.sqlite` (or `cortex decide` when stamping without `--db`). |
| **`cortex-socratic`** | **`concept`**, `scip_symbol` | Guides exploration of an `active_growth` engineering domain using Socratic inquiry anchored to verified `mastery` domains and `SCIP` symbols. |
| **`cortex-consolidate-review`** | `workspace` *(default: `.`)*, `similarity_threshold` *(default: `0.85`)* | Runs a `cortex consolidate --json` audit pruning expired Tier-2 `shadow_rule_candidates` and reporting `duplicate_pair`, `expired_review_horizon`, `stale_provisional`, and unpromoted shadow candidates. |

---

## 5. `_genesis/constitution.yaml` vs. `$CORTEX_HOME/profile.yaml` (`DIL-01..DIL-12` Calibration Matrix)

`cortex calibrate` consumes `crates/cortex-core/src/exocortex.rs::CALIBRATION_DILEMMAS`. Normative project axioms and `guardian_watch` live in `_genesis/constitution.yaml` (`cortex calibrate --project --force` in team repos), while personal language and ZPD (`identity`, `mastery`, `active_growth` only) live locally in `$CORTEX_HOME/profile.yaml` (`cortex calibrate --personal`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).

| ID | Category | Prompt Focus | Option A *(Default)* | Option B | Calibrated Effect |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`DIL-01`** | **Distributed Side Effects & SQL Safety** | Shipping payment or auth mutations under tight deadlines | Enforce idempotency keys, explicit timeouts, fault isolation, and strictly bound SQL parameters. | Allow optimistic retries and dynamic query builders when behind internal VPCs. | Sets `AX-001` baseline strictness weight (`0.98`/`0.93` vs. `0.85`/`0.80` combined with `DIL-10`). |
| **`DIL-02`** | **Protocol Openness & Tenant Isolation** | Integrating external auth, telemetry, and agent protocols in user applications | Mandate open standards (MCP, OIDC, OpenTelemetry) and derive `tenant_id` strictly from verified session claims. *(Governs user applications; CORTEX-OS itself remains zero-OIDC/IdP.)* | Accept vendor-specific SDKs and client-supplied tenant headers behind API gateways. | Sets `AX-002` baseline weight (`0.92`/`0.88` vs. `0.82`/`0.78` combined with `DIL-11`). |
| **`DIL-03`** | **Premature Abstraction Threshold** | Two modules sharing similar workflow plumbing | Wait until three concrete production use-cases exist before extracting a shared framework (Rule of Three). | Design a generic plugin abstraction early to anticipate future product lines. | Sets `AX-003.weight` (`0.95` vs. `0.80`). |
| **`DIL-04`** | **Frontend & UI State Architecture** | Experience with Frontend Architecture, State Machines, TypeScript & Modern UI | Mastery (`SENIOR_PLUS`) — skip boilerplate tutorials; challenge edge-case state transitions. | Active Growth — provide Socratic walkthroughs on state machine invariants. | Places Frontend/UI domain in `mastery` (`SENIOR_PLUS`) vs. `active_growth`. |
| **`DIL-05`** | **Container Orchestration & Zero-Trust IAM** | Experience with Container Orchestration, Observability, CI/CD & Zero-Trust IAM | Mastery (`SENIOR_PLUS`) — assume deep familiarity with isolation, OIDC, and telemetry pipelines. | Active Growth — guide step-by-step through container hardening and IAM boundaries. | Places Container/IAM domain in `mastery` (`SENIOR_PLUS`) vs. `active_growth`. |
| **`DIL-06`** | **Neuro-Symbolic Systems & Rust Kernel Design** | Exocortex assistance on Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design | Active Growth (target `ARCHITECT`) — use Socratic analogies bridging existing systems mastery. | Mastery (`SENIOR_PLUS`) — treat low-level Rust concurrency and protocol framing as routine. | Places Neuro-Symbolic/Rust domain in `active_growth` (`ARCHITECT`) vs. `mastery` (`SENIOR_PLUS`). |
| **`DIL-07`** | **Multi-Tenant Privacy & Cryptographic Lifecycle** | Guardian sensitivity for Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance | `STRICT` — require Steelman counter-theses and explicit BOLA/key-rotation verification. | `HIGH` — flag major tenant boundary changes without blocking exploratory prototypes. | Sets Privacy/Crypto `guardian_watch` sensitivity (`STRICT` vs. `HIGH`). |
| **`DIL-08`** | **Inference Token Economics & Cloud Egress** | Guardian sensitivity for Inference Token Economics, Cloud Egress & Runaway SaaS Costs | `HIGH` — enforce bounded context budgets, fail-closed `cloud_llm` egress, and cartridge caps (`<= 2`). | `STRICT` — treat every external token or SaaS call as a one-way door. | Sets Token Economics/Egress `guardian_watch` sensitivity (`HIGH` vs. `STRICT`). |
| **`DIL-09`** | **Primary Engineering Language** | Primary natural language anchoring team axioms and explanations | English (`en`) across all architectural records and prompts. | Turkish (`tr`) while preserving canonical English technical terms. | Sets `identity.primary_language` (`"en"` for A, `"tr"` for B) and selects localized `AX-001..AX-003` statements & Socratic language. |
| **`DIL-10`** | **Schema & Migration Reversibility** | Modifying persistent SQLite/PostgreSQL tables or IPC wire frames | Classify as `one_way_door` requiring Steelman challenge and explicit migration/rollback proof. | Classify additive nullable columns as `two_way_door` during early sprints. | Controls `AX-001.reversibility` (`one_way_door` vs. `two_way_door`) and adjusts `AX-001.weight` independently of `DIL-01`. |
| **`DIL-11`** | **Subagent Autonomy & Epistemic Quarantine** | Background coding agents proposing new architectural conventions | Quarantine as `PROVISIONAL` + `local_only` until local human terminal approval (`PROMOTE_TEACH_RULE`). | Allow verified CI green runs to auto-promote `two_way_door` style conventions. | Controls `AX-003.reversibility` (`one_way_door` vs. `two_way_door`), adjusts `AX-002.weight` independently of `DIL-02`, and appends `"Subagent Auto-Promotion & Epistemic Quarantine"` (`HIGH`) to `guardian_watch` on Option B. |
| **`DIL-12`** | **Axiom Review Horizon** | Frequency of non-destructive constitutional review reminders | `180` days — semi-annual architectural hygiene without auto-deleting active axioms. | `90` days — quarterly re-validation for fast-moving platform teams. | Sets `review_horizon_days` (`180` vs. `90`) across `AX-001..AX-003`. |

---

## 6. `.cortex-pack` Tag Router & `3-Hop` Chess Critic (`critic.rs`)

1. **`.cortex-pack` Domain Cartridges (`MAX_ACTIVE_PACKS = 2` with Non-Evictable `STRICT` Security Slot):** Matches `<workspace>/.cortex-pack/*.pack` by file paths (capped at `MAX_FILE_GLOB_SCORE_PER_PACK = 80` and `MAX_FILE_TAG_SCORE_PER_PACK = 36` so large PRs cannot score-flood out security cartridges), language tags (matching short `<= 4`-char tags strictly on delimiter/camelCase word boundaries, `DF-314-40`), `guardian_watch` domains, and workspace-scoped bounded SCIP BFS neighbors (`MAX_CRITIC_SCIP_BFS_HOPS = 3`, `MAX_CRITIC_SCIP_BFS_NODES = 64`, `DEFAULT_STEELMAN_SCIP_DEADLINE = 150 ms`, `CALLS`-only by default with `edge_kinds` opt-in), verifying `BLAKE3` digests. Reserves Slot 1 inside the strict `<= 2` ceiling for the highest-ranked `STRICT` Security/Compliance pack and reports overflow explicitly via `dropped_packs` / `dropped_pack_ids`.
2. **`3-Hop` Proof Chain & `falsifiable_if` Filter (`confidence >= 0.75`):** Every finding must provide a `3`-step causal chain (`Hop 1: Trigger Change` -> `Hop 2: Affected Symbol/Boundary` -> `Hop 3: Observable Failure`), a concrete non-empty `falsifiable_if` condition, and `confidence >= 0.75`; anything weaker is deterministically dropped.

---

## 7. Blind Dual-Agent `AST` Rule Synthesis (`ast_synthesis.rs`)

```mermaid
flowchart LR
    GEN["Generator Agent (generator_id)"] -->|"Draft ast-grep YAML"| GATE["cortex synthesize-rule (In-Process ast-grep-core)"]
    DESC["Natural Language Description (YAML Hidden!)"] --> TST["Blind Tester Agent (tester_id != generator_id)"]
    TST -->|"must_catch (>= 3 Distinct ASTs) + must_pass (Clean Code)"| GATE
    GATE -->|"100% must_catch + 0 False Positives"| OUT[".cortex/rules/rule_id.yml"]
    GATE -->|"Same Agent ID / Shallow AST / FP > 0"| REJ["Rejected (Validation Report)"]
```

Mandatory acceptance gates (`ast_synthesis_blind_gate.rs`, `DF-314-37`):
1. **Separate Identities & Blind-Wall Integrity:** ASCII case-insensitive `generator_agent_id != blind_tester_agent_id`, recursive structural YAML pattern extraction (`pattern` incl. `- pattern:` / `pattern: |` / `{context, selector}`, `regex`, and identifier-boundary underscore `kind:` tokens), full ancestor `O_NOFOLLOW`, and human non-subagent enforcement (`EXIT 78`).
2. **Matched-Subtree Structural AST Diversity (`>= 3`):** Zero tree-sitter `ERROR`/missing nodes and at least `3` structurally distinct **matched-subtree** `AST` shapes in `must_catch` (variable renames or wrapping one identical sink in 3 functions fail).
3. **Zero False Positives (`0` FP):** Zero matches across all `must_pass` snippets and rule-scoped (`files:`/`ignores:`) `--clean-dir` / workspace repository files.
