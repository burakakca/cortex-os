# CORTEX-OS Features and Full CLI Reference

- **Document Scope:** Root Flags, `CommandInitPolicy` (`StatelessZeroModel` vs. `LazyStatefulAllowed`), Complete CLI Command Reference, Canonical Exit Codes, `+0 MB` Exocortex MCP Tools, Exact `DIL-01..12` Calibration, `.cortex-pack` `3-Hop` Chess Critic, and Blind Dual-Agent AST Rule Synthesis
- **Product / Schema Version:** `v3.4.1` (`schema=3.3.0-FINAL`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Architecture](./architecture-and-internals.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Root Flags & Lazy Initialization Policy (`CommandInitPolicy`)

The `cortex` binary enforces a strict two-tier initialization policy so lightweight hooks (`< 15 ms`) and CI gates (`< 120 MB` RSS) never load embedding weights or open SQLite handles unnecessarily:

```bash
# Print binary version, build provenance, schema contract, and active quantization profile
cortex -V
cortex --version
# -> cortex 3.4.1 (build=3.4.1, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16)

# Verify the in-process ast-grep-core engine alongside version metadata (DOC-02)
cortex --version --ast-grep
# -> cortex 3.4.1 (build=3.4.1, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)
```

| Policy Class | Guarantee | Subcommands Covered |
| :--- | :--- | :--- |
| **`StatelessZeroModel`** (`heavy_inits == 0`) | Opens **zero** embedding model files and **zero** SQLite connections; guarantees `< 15 ms` hook latency and `< 120 MB` CI RSS. | `ci-check`, `synthesize-rule`, `doctor`, `mcp-stdio`, `calibrate`, `adr`, `rules lint`, `export-rule`, `toolchain`, all `--self-test` flags, `hook-agy pre-invocation\|pre-tool-use`, `hook-claude user-prompt-submit\|pre-tool-use`, `hook-cursor before-shell`, `hook-opencode pre-invocation\|pre-tool-use`, `hook-pi before-agent\|pre-tool-use`, `hook-gemini before-agent\|before-tool` |
| **`LazyStatefulAllowed`** | Lazily initializes only the SQLite / `RCU` / `SCIP` subsystems required for the invocation. | `serve`, `recall`, `status`, `init`, `bootstrap`, `decide`, `approve`, `feedback`, `ingest-hook`, `eval`, `scip`, `critic`, `orchestrate`, `hook-agy stop`, `hook-claude stop`, `hook-cursor stop`, `hook-opencode stop`, `hook-pi stop`, `hook-gemini after-agent` |

---

## 2. Complete CLI Command & Flag Reference

### 2.1 Memory Daemon, Health & Hybrid Retrieval (`serve`, `recall`, `status`, `mcp-stdio`)

#### `cortex serve`
Starts the `0600` `UDS` memory, `U-Gate`, and `SCIP` broker daemon (supports `launchd` and `systemd --user` socket activation).
- **Flags:** `--socket <PATH>`, `--launchd-socket <KEY>`, `--systemd-notify`, `--db <PATH>`, `--code-db <PATH>`, `--workers <N=2>`, `--verify-local-endpoint`
```bash
cortex serve --workers 2 --verify-local-endpoint
```

#### `cortex recall`
Queries hybrid `BM25 + e5-small + 2-Hop Graph + RRF (k=60)` memory over `0600` `UDS` with TR/EN-aware BPE token budgeting (`DEFAULT_HOOK_TOKEN_BUDGET = 1200` in hooks, `--token-budget <N=2048>` in CLI), returning a `<cortex_context_<nonce>>` XML envelope or `--json`.
- **Positional Argument:** `<QUERY>`
- **Flags:** `--workspace <DIR>`, `--namespace <NS>`, `--token-budget <N=2048>`, `--socket <PATH>`, `--json`, `--verify-local-endpoint`
```bash
cortex recall "SQLite physical delete and HITL approval rules" --token-budget 1200 --json
```

#### `cortex status`
Reports authenticated `cortex serve` health, active `model_id`, `RCU` epoch, and workspace binding.
- **Flags:** `--workspace <DIR>`, `--socket <PATH>`, `--json`

#### `cortex mcp-stdio`
Zero-extra-RAM (`+0 MB`) `JSON-RPC 2.0` (`2024-11-05`) stdio MCP bridge forwarding calls to `cortex serve` (auto-detects newline-delimited and `Content-Length` framing, emits compact JSON responses and MCP `initialize` `instructions`).
- **Flags:** `--socket <PATH>`, `--workspace <DIR>`, `--verify-local-endpoint`

---

### 2.2 Constitution, Contributor Init, Epistemic Decisions & Team ADRs

#### `cortex init`
Initializes a repository workspace; supports zero-friction OSS contributor setup (`--contributor`) without requiring maintainer keys or embedding downloads.
- **Flags:** `--contributor`, `--workspace <DIR>`, `--json`
```bash
cortex init --contributor
```

#### `cortex calibrate`
Answers the `12` senior engineering dilemmas (`DIL-01..DIL-12`) interactively or deterministically to write `<workspace>/_genesis/constitution.yaml` (`< 50 KB`, `O_NOFOLLOW`).
- **Flags:** `--workspace <DIR>`, `--defaults`, `--answers <A,B,...>`
```bash
cortex calibrate --answers "A,A,A,A,A,A,A,A,A,A,A,A"
```

#### `cortex decide`
Records a `HUMAN_VERIFIED` architectural decision directly in `cortex.sqlite` after passing the **`/dev/tty` 4-digit CSPRNG human presence PIN** challenge (blocked in automated `CORTEX_ORIGIN_TRACE_ID` subagent sessions).
- **Required Flags:** `--title <STR>`, `--body <STR>`
- **Optional Flags:** `--reversibility <two_way_door|one_way_door>` (default: `two_way_door`), `--sensitivity <shareable|public|local_only>` (default: `shareable`), `--uid <UID>`, `--namespace <NS>`, `--workspace <DIR>`, `--db <PATH>`, `--json`

#### `cortex approve`
Approves a queued HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`, `DEMOTE`, `MODIFY_CONSTITUTIONAL`) after verifying the **`/dev/tty` 4-digit human presence PIN** and recording the attestation in `hitl_approvals`. Updates sync live into `cortex serve`'s `ArcSwap<ActiveSnapshot>` via `wal_seq` with zero restart.
- **Positional Argument:** `<MUTATION_ID>`
- **Flags:** `--reviewer <STR=local_human_cli>`, `--note <STR>`, `--sensitivity <shareable|local_only|public>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex approve mut_019a8c4e7f --reviewer "burak" --note "Approved in architecture review" --sensitivity shareable --json
```

#### `cortex adr` (`stamp`, `adopt`, `revoke`)
Manages Markdown Architectural Decision Records (`docs/adr/*.md`) with `O_NOFOLLOW`, partial-staging (`git add -p` / `MM`) guards, `/dev/tty` PIN verification, and `_genesis/maintainers.toml` Ed25519/SSHSIG (`cortex_sig`) team verification:
- `cortex adr stamp --staged [--workspace <DIR>] [--db <PATH>]`: Computes canonical digests for staged ADRs and writes frontmatter hashes atomically.
- `cortex adr adopt <PATH_OR_UID>`: Adopts a maintainer-signed or reviewed team ADR into `HUMAN_VERIFIED` workspace memory.
- `cortex adr revoke <UID_OR_PATH> --reason <STR>`: Transitions an obsolete ADR to `DEPRECATED` (never physically deleted), surfacing it in query-relevant `<revoked_decisions>`.

#### `cortex export-rule`, `cortex rules lint`, `cortex feedback`
- `cortex export-rule <UID>`: Exports a verified decision or rule into a shareable `.cortex/rules/*.yml` or ADR artifact for team Git review.
- `cortex rules lint [--workspace <DIR>]`: Statically validates `.cortex/rules/*.yml` syntax, `ast-grep-core` pattern compilation, and metadata completeness without mutating files.
- `cortex feedback <UID> --useful|--noisy [--note <STR>]`: Records human signal on recalled rules into `events.sqlite` / access scoring to calibrate retrieval relevance.

#### `cortex ingest-hook`
Routes single utterances, `.jsonl` transcripts, or read-only `.md` files through the bilingual (`EN`/`TR`) `LanguageProfile` **U-Gate** (`transcript_watermarks` tracking).
- **Flags:** `--text <STR>`, `--lang <ISO=tr>`, `--md <PATH>`, `--transcript <PATH>`, `--conversation-id <ID>`, `--workspace <DIR>`, `--db <PATH>`, `--socket <PATH>`, `--origin-trace-id <ID>`, `--json`

---

### 2.3 Multi-Harness Bootstrap & Lifecycle Hooks

#### `cortex bootstrap`
Materializes `O_NOFOLLOW`-verified native layouts, universal root `AGENTS.md` (`<= 2.4 KB`), and 3 progressive-disclosure `SKILL.md` bundles (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`).
- **Flags:**
  - `--target <antigravity|claude|cursor|opencode|pi|all|gemini-legacy>` *(default: `antigravity`; `all` targets the 5 first-class harnesses `{Antigravity, Claude, Cursor, OpenCode, Pi}`; `gemini-legacy` is isolated for enterprise/Vertex Gemini CLI setups)*
  - `--pin-bin [PATH]` *(pins the active `cortex` binary automatically when passed bare, or an explicit `<PATH>`, in generated MCP/hook configs)*
  - `--oss-contributor` *(configures zero-friction POSIX contributor hook mode)*
  - `--profile <default|lean>` *(default enables proactive Socratic coaching; `lean` trims directive prompts)*
  - `--workspace <DIR>`, `--db <PATH>`

#### Harness Hook Bridges (`hook-agy`, `hook-claude`, `hook-cursor`, `hook-opencode`, `hook-pi`, `hook-gemini`)
All hook bridges read JSON from `stdin` and return pure single-line JSON on `stdout` (`--self-test`, `--socket <PATH>`, `--db <PATH>`):

| Command | Event Arguments (`<EVENT>`) | Target Harness |
| :--- | :--- | :--- |
| `cortex hook-agy` | `pre-invocation` \| `pre-tool-use` \| `stop` | Google Antigravity (`agy` CLI / IDE / 2.0) |
| `cortex hook-claude` | `user-prompt-submit` \| `pre-tool-use` \| `stop` | Claude Code (`claude`) |
| `cortex hook-cursor` | `before-shell` \| `stop` | Cursor (`cursor`) |
| `cortex hook-opencode` | `pre-invocation` \| `pre-tool-use` \| `stop` | OpenCode (`opencode`) |
| `cortex hook-pi` | `before-agent` \| `pre-tool-use` \| `stop` | Pi Coding Agent (`pi`) |
| `cortex hook-gemini` | `before-agent` \| `before-tool` \| `after-agent` | Enterprise Gemini Legacy (`--target gemini-legacy`) |

---

### 2.4 Code Graph, Semantic Critic & Rule Synthesis (`scip`, `critic`, `synthesize-rule`)

- **`cortex scip [index|ingest]`:** Runs language indexers inside secret-protected OS sandboxes (`macOS Seatbelt Mode A` or `Linux bwrap + OverlayFS`) and populates `cortex_code.sqlite` + `scip_symbols_fts`. Flags: `--workspace`, `--socket`, `--direct`, `--code-db`, `--cortex-home`, `--profile`, `--linux-sandbox-script`, `--cmd`, `--scip-file`, `--force`, `--ci-ephemeral`, `--offline`, `--json`.
- **`cortex critic`:** Activates up to `2` `.cortex-pack/*.pack` domain cartridges via `1-hop` SCIP neighbor tags and filters `3-Hop` Chess Critic candidates (`falsifiable_if` non-empty, `confidence >= 0.75`). Flags: `--files`, `--diff`, `--packs-dir`, `--candidates-json`, `--synthesize-rule`, `--workspace`, `--db`, `--code-db`, `--json`.
- **`cortex synthesize-rule`:** Executes Blind Dual-Agent in-process `ast-grep-core` synthesis (`generator_id != tester_id`, `>= 3` structurally distinct `must_catch` ASTs, `0` false positives on `must_pass` / `--clean-dir`). Flags: `[<BUNDLE_POS>]`, `--bundle`, `--rule-yaml`, `--description`, `--generator-id`, `--tester-id`, `--must-catch`, `--must-pass`, `--clean-dir`, `--out-dir`, `--no-stage`, `--workspace`, `--json`.

---

### 2.5 Stateless PR Gate, Meta-Harness, Toolchain & Diagnostics

- **`cortex ci-check`:** Two-tier stateless (`StatelessZeroModel`, `< 120 MB` RSS) PR gate using `git ls-tree -r -z` + a persistent `git cat-file --batch` blob reader (`Tier 1`) and `RISK-019-SCIP` `<= 5`-hop reachability + `SARIF 2.1.0` (`Tier 2`). Flags: `--tier <1|2>`, `--base`, `--head`, `--head-tree`, `--policy-dir`, `--rename-map`, `--max-fanout-files <N=200>`, `--min-ast-nodes <N=15>`, `--min-normalized-tokens <N=25>`, `--base-scip`, `--head-scip`, `--no-ignore`, `--policy-approved`, `--suppression-approved`, `--sarif-out`, `--ci-ephemeral`, `--offline`, `--skip-worktree-ignored-probe`, `--workspace`, `--json`.
- **`cortex orchestrate`:** Runs subagent commands (`--runner <srt|container-use|direct-test>`) under `0400` `srt` or `UID 1000` `container-use` isolation with temporary `GIT_INDEX_FILE` verification and up to `--max-retries 2` repair cycles. Flags: `--runner`, `--cmd`, `--base`, `--base-scip`, `--head-scip`, `--max-retries`, `--test-cmd`, `--workspace`, `--cortex-home`, `--srt-bin`, `--container-use-bin`, `--srt-settings`, `--origin-trace-id`, `--db`, `--candidate-utterance`, `--lang`, `--json`.
- **`cortex toolchain install`:** Verifies and installs `SHA-256`-pinned SCIP indexers and signed `multilingual-e5-small` weights from `toolchains.lock.json` (`EXIT 74` on checksum mismatch). Flags: `[<TOOL>]`, `--all`, `--lockfile`, `--platform`, `--archive`, `--dest-root`, `--json`.
- **`cortex doctor`:** Read-only preflight audit across `DOC-01..DOC-09` (including `PATH` checks, 5-harness layouts, and `DOC-09` MCP config poisoning/pinning scan). Flags: `--workspace`, `--cortex-home`, `--socket`, `--json`.
- **`cortex eval`:** Runs quantitative `U-Gate` (`FP/FN <= 5%`), `recall_context` (`MRR@5 >= 0.80`), and `120`-PR pilot (`FPR <= 5.0%`, `100%` suppression capture) benchmarks. Flags: `--ugate-corpus`, `--recall-corpus`, `--pr-corpus`, `--json`.

---

## 3. Canonical Exit Codes (`crates/cortex-cli/src/exit_codes.rs`)

| Exit Code | Symbolic Name | Trigger Condition |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | All governance, verification, or orchestration steps succeeded. |
| `1` | `EXIT_CI_VIOLATION` | `Tier 1` AST rule violation, `route-guard` regression, or `Tier 2` `RISK-019-SCIP` call-path violation detected. |
| `64` | `CORTEX_ERR_SHALLOW_REPO` / `CLI_USAGE_ERROR` | Shallow clone (missing `--base` commit objects), invalid CLI arguments, or malformed plugin schema. |
| `65` | `CORTEX_ERR_NO_PROJECT_MARKER` | Supported project marker (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`) missing. |
| `71` | `XNU_NESTED_SEATBELT` | Nested macOS `sandbox-exec` rejected (route `cortex scip` through `launchd` `cortex serve` Mode A). |
| `74` | `CORTEX_ERR_CHECKSUM_MISMATCH` | Downloaded or installed toolchain artifact failed `toolchains.lock.json` `SHA-256` verification. |
| `76` | `CORTEX_ERR_IPC_PROTOCOL` | `0600` `UDS` protocol, `EUID` peer match, or `ws_cap.token` authentication failure. |
| `77` | `CORTEX_ERR_SANDBOX_UNAVAILABLE` | Required OS sandbox (`sandbox-exec`, `bwrap + OverlayFS`, `srt`, or `container-use`) missing or unusable. |
| `78` | `POLICY_TAMPER_DETECTED` | Unauthorized modification of protected governance, plugin, sandbox, or `.env*` paths, symlink escape, or agent governance bypass attempt. |
| `79` | `SUPPRESSION_BYPASS_REQUIRES_APPROVAL` | Newly added (`+` line) `// cortex-ignore` or `// ast-grep-ignore` without `--suppression-approved` (pure `.md`/`.markdown` files exempt). |
| `80` | `HITL_BYPASS_REVIEW` | Inline suppression added during `cortex orchestrate` subagent run; halted for human review. |
| `81` | `NEEDS_HUMAN_INTERVENTION` | `cortex orchestrate` exhausted `1 + max_retries` mechanical repair budget; circuit breaker tripped. |

---

## 4. Cognitive Exocortex MCP Tools (`+0 MB` RAM)

`cortex mcp-stdio` exposes four tools (returning compact JSON payloads and including governance `instructions` in the MCP `initialize` response):

| MCP Tool | Required Parameters (`inputSchema`) | Cognitive Role & Safety Guarantee |
| :--- | :--- | :--- |
| **`recall_context`** | `query` *(optional: `namespace`, `token_budget >= 64`)* | Queries hybrid `RRF` memory + `SCIP` symbols, returning active decisions, `<= 20%` query-relevant `<revoked_decisions>`, and review-horizon reminders inside a `128-bit CSPRNG` XML envelope. |
| **`cortex_steelman_challenge`** | `decision_summary`, `reversibility` (`one_way_door` \| `two_way_door`) *(optional: `namespace`)* | Generates the strongest counter-thesis (`steelman`) and at least `3` blind spots using up to the top `5` relevant `_genesis/constitution.yaml` axioms and prior failures. |
| **`cortex_teach_rule`** | `title`, `body` *(optional: `reversibility`, `namespace`)* | Stages natural-language rules in `cortex.sqlite` as `PROVISIONAL` + `local_only` with zero workspace file pollution (`draft_rule_path: null`), opening a `PROMOTE_TEACH_RULE` HITL mutation. **Blocked (`-32001`)** in subagent sessions (`CORTEX_ORIGIN_TRACE_ID` set). |
| **`cortex_socratic_explain`** | `concept` *(optional: `scip_symbol_opt`, `namespace`)* | **Enabled proactively by default** (disable directive prompting with `cortex bootstrap --profile lean`). Bridges `active_growth` areas to the developer's `mastery` domains and `SCIP` symbols via Socratic guiding questions. |

---

## 5. `_genesis/constitution.yaml` (`DIL-01..DIL-12` Calibration Matrix)

`cortex calibrate` encodes your team's architectural axioms across `12` concrete engineering dilemmas (`crates/cortex-cli/src/calibrate.rs`), feeding `CONSTITUTIONAL` axioms into `cortex_steelman_challenge` and `cortex_socratic_explain`:

| ID | Category | Prompt Focus | Option A *(Default)* | Option B |
| :--- | :--- | :--- | :--- | :--- |
| **`DIL-01`** | **Distributed Side Effects & SQL Safety** | Shipping payment or auth mutations under tight deadlines | Enforce idempotency keys, explicit timeouts, fault isolation, and strictly bound SQL parameters. | Allow optimistic retries and dynamic query builders when behind internal VPCs. |
| **`DIL-02`** | **Protocol Openness & Tenant Isolation** | Integrating external auth, telemetry, and agent protocols | Mandate open standards (MCP, OIDC, OpenTelemetry) and derive `tenant_id` strictly from verified session claims. | Accept vendor-specific SDKs and client-supplied tenant headers behind API gateways. |
| **`DIL-03`** | **Premature Abstraction Threshold** | Two modules sharing similar workflow plumbing | Wait until three concrete production use-cases exist before extracting a shared framework (Rule of Three). | Design a generic plugin abstraction early to anticipate future product lines. |
| **`DIL-04`** | **Frontend & UI State Architecture** | Experience with Frontend Architecture, State Machines, TypeScript & Modern UI | Mastery (`SENIOR_PLUS`) — skip boilerplate tutorials; challenge edge-case state transitions. | Active Growth — provide Socratic walkthroughs on state machine invariants. |
| **`DIL-05`** | **Container Orchestration & Zero-Trust IAM** | Experience with Container Orchestration, Observability, CI/CD & Zero-Trust IAM | Mastery (`SENIOR_PLUS`) — assume deep familiarity with isolation, OIDC, and telemetry pipelines. | Active Growth — guide step-by-step through container hardening and IAM boundaries. |
| **`DIL-06`** | **Neuro-Symbolic Systems & Rust Kernel Design** | Exocortex assistance on Neuro-Symbolic Systems, Rust Systems & Protocol Design | Active Growth (target `ARCHITECT`) — use Socratic analogies bridging existing systems mastery. | Mastery (`SENIOR_PLUS`) — treat low-level Rust concurrency and protocol framing as routine. |
| **`DIL-07`** | **Multi-Tenant Privacy & Cryptographic Lifecycle** | Guardian sensitivity for Multi-Tenant Data Privacy, Cryptography & Compliance | `STRICT` — require Steelman counter-theses and explicit BOLA/key-rotation verification. | `HIGH` — flag major tenant boundary changes without blocking exploratory prototypes. |
| **`DIL-08`** | **Inference Token Economics & Cloud Egress** | Guardian sensitivity for Inference Token Economics, Cloud Egress & SaaS Costs | `HIGH` — enforce bounded context budgets, fail-closed `cloud_llm` egress, and cartridge caps (`<= 2`). | `STRICT` — treat every external token or SaaS call as a one-way door. |
| **`DIL-09`** | **Primary Engineering Language** | Primary natural language anchoring team axioms and explanations | Turkish (`tr`) while preserving canonical English technical terms. | English (`en`) across all architectural records and prompts. |
| **`DIL-10`** | **Schema & Migration Reversibility** | Modifying persistent SQLite/PostgreSQL tables or IPC wire frames | Classify as `one_way_door` requiring Steelman challenge and explicit migration/rollback proof. | Classify additive nullable columns as `two_way_door` during early sprints. |
| **`DIL-11`** | **Subagent Autonomy & Epistemic Quarantine** | Background coding agents proposing new architectural conventions | Quarantine as `PROVISIONAL` + `local_only` until local human terminal approval (`PROMOTE_TEACH_RULE`). | Allow verified CI green runs to auto-promote `two_way_door` style conventions. |
| **`DIL-12`** | **Axiom Review Horizon** | Frequency of non-destructive constitutional review reminders | `180` days — semi-annual architectural hygiene without auto-deleting active axioms. | `90` days — quarterly re-validation for fast-moving platform teams. |

---

## 6. `.cortex-pack` Tag Router & `3-Hop` Chess Critic (`critic.rs`)

1. **`.cortex-pack` Domain Cartridges (`<= 2` per review):** Matches `<workspace>/.cortex-pack/*.pack` by file paths, language tags, and `1-hop` `SCIP` symbol neighbors, verifying `BLAKE3` digests and activating at most the top `2` cartridges.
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

Mandatory acceptance gates:
1. **Separate Identities:** `generator_agent_id != blind_tester_agent_id`.
2. **Structural AST Diversity (`>= 3`):** At least `3` structurally distinct `AST` shapes in `must_catch` (variable renames alone fail).
3. **Zero False Positives (`0` FP):** Zero matches across all `must_pass` snippets and `--clean-dir` repository files.
