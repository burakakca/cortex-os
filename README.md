# CORTEX-OS

**Local-First Hybrid Cognitive Exocortex (`MCP Exocortex`), External-Isolation Meta-Harness, and Two-Tier Stateless PR Governance Kernel**

- **Product / Binary Version (`SemVer`):** `3.9.0` *(in preparation via `mise run release-prep` · `Cargo.toml` Single Source of Truth · [Changelog](CHANGELOG.md) · Storage & Wire Schema: `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, Migration v5 / `user_version = 5` per [ADR-0005](docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) & [ADR-0009](docs/adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md))*
- **Rust Toolchain & Memory Safety:** `rust-version = "1.100"` (`edition = "2024"`, `mise.toml`: `rust = "1.100.0"`, `node = "26.13.1"`, `pnpm = "10.26.0"`, `python = "3.15.2"`, `go = "1.27.4"`, compiler-enforced **`#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli`**, with all 40 OS-FFI `unsafe` blocks strictly isolated in `crates/cortex-sys` per [ADR-0006](docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md))
- **Verified Benchmark Baseline:** Workspace test suite passing (`cortex-sys` + `cortex-core` + `cortex-admin` + `cortex-cli`), explicit **`offline_smoke`** vs. **`neural_semantic`** `cortex eval` split (`eval/ugate_v2_multilingual_benchmark.json` 6-language disjoint `train`/`val`/`blind_holdout` targeting `<= 2.0%` passive FP, `>= 95.0%` 6-language conflict recall, `100%` cross-session corroboration with `AC-06.1` subagent block, `< 0.1 ms` compile-time `DecisionHead`, `< 80 ms` neural p95; locked `eval/sprint2_recall_corpus.json` `MRR@5 >= 0.80` / `0.0` leakage and `eval/sprint5_pr_benchmark.json` `120`-PR pilot `1.64%` FPR / `100%` suppression & tamper capture preserved intact)
- **License:** `Apache-2.0` ([LICENSE](LICENSE)) · [Contributing Guide](CONTRIBUTING.md)

> [!TIP]
> **New to CORTEX-OS?** Start with the **[Product Introduction & Getting Started Guide](docs/product-overview-and-getting-started.md)** for a jargon-free overview, tool comparison matrix, 3-minute **Greenfield** setup, and zero-disruption **Brownfield** monorepo adoption roadmap.

---

## Open-Core Red-Line Pledge

CORTEX-OS is built on an explicit, permanent open-core commitment:

> **The local kernel, `HITL` epistemic safety, live lifecycle hooks (`EXIT 78` / `EXIT 79`), `cortex orchestrate`, self-hosted CI `cortex ci-check` (both Tier 1 and Tier 2), and the self-hosted `Cortex Relay` (`cortex relay serve` + `cortex sync`) are permanently free under `Apache-2.0` (`$0`, zero telemetry, zero cloud account required).**

Your architecture, codebase, SQLite memory, and `SCIP` symbol graphs stay on your workstation and your own infrastructure. Per our **Local-First & Open-Core Architectural Principle**, multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting remain permanently excluded from the CORTEX-OS core and relay binary *(while Constitutional Axiom `AX-003` enforces the Rule of Three against premature abstractions)*.

---

## 1. Executive & Engineering Summary

**CORTEX-OS** is a single-binary Rust engineering kernel that deterministically eliminates **context rot**, **architectural drift**, **subagent policy/secret tampering**, and **LLM self-corroboration hallucinations** in AI-assisted software engineering.

Without requiring heavy server infrastructure or external vector databases, it operates across four complementary pillars:

1. **Local-First Hybrid Cognitive Exocortex (`cortex serve` + `cortex mcp-stdio`):** Strictly separates the **Enforcement Plane** (`_genesis/constitution.yaml` project axioms + `guardian_watch`, `_genesis/maintainers.toml` domain-scoped RBAC/veto, `policy.lock.json` `schema_version: "1.1"` sealing `constitution`, recursive `.cortex/rules/**`, `maintainers.toml`, and `.cortex-pack/*.pack` across 9/9 runtime `PolicyControls` per `ADR-0003`/`ADR-0004`) from the non-authoritative **Personal Cognitive Plane** (`$CORTEX_HOME/profile.yaml`, fallback `~/.cortex/profile.yaml`, read-only per-request overlay in `cortex serve` with stat-fingerprinted caching carrying only personal `identity`, `mastery`, and `active_growth` — never `guardian_watch` or `axioms`). Combines human-verified multi-sig Architectural Decision Records (`docs/adr/*.md` with frontmatter `path_globs`, `risk_tags`, `supersedes`, `cortex_sigs`, and atomic `md_sync` downgrade on veto/tamper/revocation), live MCP/hook `active_paths`/`changed_files` scoping (`1.25x` RRF boost + bounded 3-hop workspace-scoped SCIP BFS + `MAX_ACTIVE_PACKS = 2` non-evictable `STRICT` Security slot), revoked decisions (`<revoked_decisions>`), active scoped access grants (`<active_grants>` / `cortex grant`), language-agnostic **U-Gate v2** (`ADR-0008`: `0` static language files, universal Unicode NFC + `.to_lowercase()` prefilter, compile-time embedded pure-Rust `DecisionHead`, default-deny `Embedder::is_neural_e5()`, 4-outcome `UGateV2Decision` with fail-safe `EscalateConflict`), and `SCIP` symbol graphs in dual-SQLite (`cortex.sqlite` Migration v5 `3.5.0-FINAL` / `user_version = 5` building on v4 `UNIQUE(namespace, uid)` with Tier-2 `shadow_rule_candidates` 256/ns 14-day TTL, `pending_hitl_mutations.{supersedes_uid,related_candidates_json}`, 4-path unified atomic `SUPERSEDES`, and dormant `node_access_counts`/`outbox_queue` per `ADR-0009` + `cortex_code.sqlite` per-namespace `scip_meta` + `events.sqlite` queue & end-to-end `BLAKE3` `audit_ledger`) backed by overflow-safe lock-free `ArcSwap<ActiveSnapshot>` `RCU` memory (`CXSNAP34` binary snapshots) and real triple-target local neural `multilingual-e5-small` embeddings (`ADR-0006`). Connects across all **6/6 harnesses** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) over a `0600` Unix Domain Socket (`UDS`) and a `+0 MB` RAM `cortex mcp-stdio` bridge (**5 Exocortex MCP tools** including primary rule-capture channel `cortex_teach_rule` with optional `supersedes_uid`, `polarity_hint`, and top-3 `related_candidates`, plus `cortex_request_access`, runtime `additionalProperties: false`, `active_grants_count`, `active_pack_ids`/`pack_blind_spots` + 5 `prompts/list` workflow prompts; passive `Stop`-hook harvesting acts as a secondary safety net on supported harnesses requiring real `multilingual-e5-small`)—with automatic **Stateless Read-Only** offline fallback from `_genesis/constitution.yaml` and stamped `docs/adr/*.md`.
2. **Two-Tier Stateless Team PR Gate (`cortex ci-check`):** Pairs a zero-DB, zero-model **CI Gate Tier 1** in-process `ast-grep-core` gate (`StatelessZeroDb`, `< 120 MB` RSS, `git cat-file --batch` pipeline, base `policy.lock.json` ratchet, `P95 <= 8s` warm local binary / `< 15s` CI container) with a **CI Gate Tier 2** semantic reachability gate (`RISK-019-SCIP` `CALLS`-only `<= 5`-hop path analysis, sharded SCIP graph merging via `--base-scip-shard`/`--head-scip-shard`, `P95 < 90s`, `SARIF 2.1.0`).
3. **External-Isolation Meta-Harness (`cortex orchestrate`):** Executes subagent tasks (`agy`, `claude`, `codex`, `opencode run`, `pi -p`) inside read-only staged (`0400`) `srt` (Anthropic Sandbox Runtime) or `UID 1000` `container-use` sandboxes (with optional `--worktree` detached Git worktrees, `--from-sarif` repair seeding, `--resume` `0600` checkpoint continuation, and default-on strict allowlist secret redaction `--redact-secrets` / `--allow-secret-env` with bounded UTF-8-safe capture). Immediately upon completion, it runs closed-loop `Tier 1` verification and project tests over a temporary `GIT_INDEX_FILE` snapshot, tripping a circuit breaker (`EXIT 81`, `NEEDS_HUMAN_INTERVENTION`) after at most `2` automated repair retries.
4. **Self-Hosted E2EE Team Sync, Audit Ledger & Admin Surfaces (`cortex relay`, `sync`, `audit`, `rules pack`, `adr site`, `consolidate`, `tui`, `ui`):** Synchronizes `shareable`/`public` architectural memory across teammates via a self-hosted HTTP/1.1 `Cortex Relay` (`relay.sqlite`, mandatory `https://` for non-loopback clients, `strictly_local` egress enforcement, `0600` `--token-file` / `CORTEX_RELAY_TOKENS`, strict HTTP/1.1 framing) with pure-Rust `BLAKE3` XOF + Encrypt-then-MAC E2EE envelopes, unconditional protection of local `CONSTITUTIONAL` axioms (`ConstitutionalMutationForbidden`), post-`200 OK` per-project DEK cryptographic shredding (`cortex sync shred` with quorumed `RedactedTombstone`), M-of-N maintainer quorum verification, and split-brain conflict branching (`::conflict::`, never silent LWW)—complemented by an end-to-end tamper-evident `BLAKE3` hash-chained `audit_ledger` (`cortex audit verify|export`), signature-required-by-default acceptance-tested rule/ADR cartridges (`cortex rules pack verify|install`, `--allow-unsigned` opt-in), a zero-CDN static ADR portal (`cortex adr site`), namespace-scoped memory consolidation (`cortex consolidate`), an ANSI/Bidi-sanitized 4-tab terminal dashboard (`cortex tui`), `cortex-admin` revision history & FinOps budget utilization, and an authenticated loopback-only WebAuthn/PIN admin console (`cortex ui` with memory-only `X-Cortex-CSRF`/Bearer auth on all `/api/*`).

---

## 2. Core Problems Solved

| Problem Class | Classic Agent Failure Mode | CORTEX-OS Deterministic Solution |
| :--- | :--- | :--- |
| **`/compact` Context Amnesia** | Long sessions compact the context window, causing agents to forget architectural constraints and re-implement revoked patterns. | Before prompts (`PreInvocation` / `UserPromptSubmit` / `beforeSubmitPrompt` / `before_agent_start`), `FTS5 BM25 + 384d triple-target multilingual-e5-small + 2-Hop Graph + RRF (k=60)` (with live frontmatter `path_globs` + MCP/hook `active_paths` `1.25x` boosting and `IVF` cluster acceleration at `>= 10,000` nodes) injects active and `<= 20%` query-relevant `<revoked_decisions>` inside a `1200`-token TR/EN-aware BPE budget with compaction-aware post-budget `(session_id, uid, wal_seq)` delta deduplication (`SessionDedupCache` & stateless offline `.seen`) and a `128-bit` CSPRNG / keyed-`BLAKE3` nonce XML envelope. |
| **Architectural Drift & Short-Wrapper Trap** | Rule violations and regressions hidden behind file moves or small helper wrappers slip into `main`. | `CI Gate Tier 1` applies `4`-rule Kuhn-Munkres `AST` rename reconciliation (`Jaccard >= 0.80`, `min_ast_nodes >= 15`, `min_normalized_tokens >= 25`) across recursive `.cortex/rules/**` to tolerate legacy moves while blocking the `87.1%` short-wrapper trap; `CI Gate Tier 2` verifies `SCIP` `CALLS` paths (including sharded monorepo `.scip` graphs). |
| **Policy Tampering & Secret Leakage** | Agents edit their own rules (`AGENTS.md`, `.cortex/rules`), hooks, or `.env` files—or run `cortex approve` / `cortex grant` / `gh pr edit` label bypasses—to force green checks. | `< 15 ms` `StatelessZeroDb` `PreToolUse` / `beforeMCPExecution` / `tool.execute.before` / `tool_call` hooks (`POSIX namei` parent-symlink resolver + hardened shell lexer incl. `<(...)` process substitution & wrappers, 4-Tier `ADR-0002` grants, 6-harness owning-harness-only internal runtime isolation per `ADR-0005` §4, `strictly_local` prompt-hook notice, and recursive MCP payload extraction), `policy.lock.json` v1.1 `BLAKE3` strictness ratchets (`9/9` runtime `PolicyControls` + `DOC-13`), language-aware suppression scanning with `-U0` head-blob lookup, and `ci-check` / default-on `orchestrate --redact-secrets` enforce `EXIT 78` / `79` and scan MCP configs via `DOC-09`. |
| **LLM Self-Corroboration** | A subagent's flawed assumption is written directly as a permanent `HUMAN_VERIFIED` team rule, poisoning future sessions. | Layered OS peer ancestry quarantine (`cortex-sys::proc` `CORTEX_ORIGIN_TRACE_ID` + strict PID-1 session-root validation per `ADR-0005` §3), mandatory typed `ApprovalAttestation`, and SQLite `Migration v1..v5` (`3.5.0-FINAL` / `user_version = 5`, `UNIQUE(namespace, uid)`) `INSERT` + residual-column `UPDATE` HITL triggers quarantine all agent outputs, external `cortex adr add\|update` imports, EARS `spec to-adr` drafts, and `rules pack install` cartridges as `PROVISIONAL` + `local_only` (`decide`/`approve`/`adr adopt` also default to `local_only`), while `ADR-0009` enforces `AC-06.1` subagent quarantine on Tier-2 `shadow_rule_candidates`, `CONSTITUTIONAL`-immune `trg_nodes_guard_verified_hitl`, and 4-path unified atomic `SUPERSEDES` promotion (`cortex approve --supersede`). Promotion to `HUMAN_VERIFIED` requires physical `/dev/tty` 4-digit CSPRNG PIN verification (zero production test bypasses), bound WebAuthn UV (`cortex ui`), or Ed25519 SSHSIG multi-sig (`cortex_sigs`) & domain-scoped RBAC/veto verification (`_genesis/maintainers.toml`, `ADR-0004` closing unsigned `/dev/tty` at quorum 1 across all 10 surfaces whenever `maintainers.toml` exists), with atomic `md_sync` downgrade on veto/tamper/revocation. |

> [!IMPORTANT]
> No AI agent in CORTEX-OS can ever directly create a `HUMAN_VERIFIED` or `CONSTITUTIONAL` node, physically delete records (`PHYSICAL_DELETE_FORBIDDEN`), or relax governance rules. Epistemic authority always remains at the local human terminal.

---

## 3. System Architecture

The diagram below illustrates the end-to-end interaction across the **5 first-class agent harnesses** (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi Coding Agent**; plus isolated **Gemini Legacy** for 6/6 MCP coverage), the `0600` local `UDS` daemon, dual-SQLite (`Migration v5` `3.5.0-FINAL`) + `events.sqlite` + overflow-safe lock-free `RCU` memory, and stateless `CI / Orchestrate` gates:

```mermaid
flowchart TD
    subgraph Harnesses["5 First-Class Agent Harnesses (+ Universal Root AGENTS.md & SKILL.md)"]
        AGY["Google Antigravity (agy CLI / IDE / 2.0)"]
        CLD["Claude Code (.mcp.json + .claude)"]
        CUR["Cursor (.cursor/mcp.json + hooks.json)"]
        OCD["OpenCode (opencode.json + .opencode/plugins)"]
        PI["Pi Coding Agent (.pi/mcp.json + .pi/extensions)"]
    end

    subgraph Bridges["Zero-DB / Zero-Model Bridges (StatelessZeroDb / SqliteOnlyZeroModel)"]
        MCP["cortex mcp-stdio (+0 MB RAM, JSON-RPC 2.0, Primary cortex_teach_rule)"]
        HAGY["cortex hook-agy (PreInvocation / PreToolUse / Stop)"]
        HCLD["cortex hook-claude (UserPromptSubmit / PreToolUse / Stop)"]
        HCUR["cortex hook-cursor (beforeSubmitPrompt / beforeShellExecution / beforeMCPExecution / preToolUse / stop)"]
        HOCD["cortex hook-opencode (pre-invocation / pre-tool-use / stop)"]
        HPI["cortex hook-pi (before-agent / pre-tool-use / stop)"]
    end

    subgraph Daemon["Cognitive Kernel Daemon (cortex serve + Offline Stateless Fallback)"]
        UDS["0600 UDS + EUID / Layered PID Ancestry (cortex-sys) + ws:<blake3> ws_cap.token"]
        UGATE["Language-Agnostic U-Gate v2 (0 Lang Files + Pure-Rust DecisionHead + is_neural_e5 + Shadow Buffer)"]
        RCU["ArcSwap ActiveSnapshot + Overflow-Safe DeltaOverlay + Bounded Min-Heap"]
        EMB["Triple-Target multilingual-e5-small (candle / ort / tract + Deterministic Fallback)"]
        RET["1200-tok BPE Budget + Post-Budget Delta Dedup + CSPRNG XML"]
    end

    subgraph Storage["Storage, Code Graph, Audit Ledger & Self-Hosted Relay"]
        DB1["cortex.sqlite (Migration v5 3.5.0-FINAL + shadow_rule_candidates + Atomic SUPERSEDES)"]
        DB2["cortex_code.sqlite (Per-Namespace scip_meta + Egress-Isolated SCIP + scip_symbols_fts)"]
        EVDB["events.sqlite (EventsStore + End-to-End BLAKE3 audit_ledger + JSONL Queue)"]
        SNAP["snapshot.bin (CXSNAP34 Binary + Keyed BLAKE3 MAC + model_id)"]
        RELAY["relay.sqlite (cortex relay serve HTTPS/0600 --token-file + E2EE sync)"]
    end

    subgraph Gates["Stateless Governance, Isolation & Admin Surfaces"]
        ORCH["cortex orchestrate (srt 0400 / container-use UID 1000 / Default-On Allowlist Secret Proxy)"]
        CI1["cortex ci-check --tier 1 (git cat-file --batch + AST + Rename + policy.lock.json v1.1)"]
        CI2["cortex ci-check --tier 2 (RISK-019-SCIP <= 5 Hop + Shards + SARIF 2.1.0)"]
        SCIPS["SCIP Indexer (macOS Seatbelt Mode A / Linux bwrap --clearenv + OverlayFS)"]
        ADMIN["cortex tui (Sanitized) / ui (Auth /api/* + CSRF) / adr site / consolidate / audit / rules pack"]
    end

    AGY --> MCP & HAGY
    CLD --> MCP & HCLD
    CUR --> MCP & HCUR
    OCD --> MCP & HOCD
    PI --> MCP & HPI

    MCP & HAGY & HCLD & HCUR & HOCD & HPI --> UDS
    UDS --> UGATE & RET
    UGATE --> DB1
    DB1 --> RCU
    DB1 <--> SNAP
    DB1 --> EVDB
    DB1 <--> RELAY
    DB1 & EVDB --> ADMIN
    EMB --> RET
    RCU --> RET
    DB2 --> RET

    HAGY & HCLD & HCUR & HOCD & HPI --> CI1
    ORCH --> CI1
    CI1 --> CI2
    SCIPS --> DB2
```
---

## 4. Installation & Triple-Target Build Matrix (`mise` + `Cargo`)

The repository root `mise.toml` and `.cargo/config.toml` pin local development and production builds deterministically (`RUSTC_WRAPPER=""`, zero `RUST_MIN_STACK` environment mutation):

```bash
# 1. Activate pinned toolchains (Rust 1.100.0, Node 26.13.1, pnpm 10.26.0, Python 3.15.2, Go 1.27.4)
mise install

# 2. Run workspace tests (cortex-sys + cortex-core + cortex-admin + cortex-cli)
mise exec -- cargo test --workspace

# 3. Build the release binary (or slim zero-model binary with `--no-default-features`)
mise exec -- cargo build --release

# 4. Install the binary onto PATH (optional)
install -m 0755 ./target/release/cortex ~/.local/bin/cortex
```

### Triple-Target Compilation & Neural Runtime Matrix (`ADR-0006`)

| Target Triple | Cargo Feature Flags | Embedding Runtime & Immutable `model_id` | Linker & Memory Hardening |
| :--- | :--- | :--- | :--- |
| `aarch64-apple-darwin` / `x86_64-apple-darwin` | Default (`embed-runtime`: `candle-core` + `candle-nn` Accelerate) | Real 12-layer HuggingFace `BertModel` (`vocab_size=250037`, `max_pos=512`, `type_vocab_size=2`, `eps=1e-12`, 0-based `position_ids`) via zero-`mmap` `File::read` + `safetensors::load_buffer` (`multilingual-e5-small-v1-candle-f16`) | Native macOS Mach-O, zero `mmap` (`SIGBUS` immunity) |
| `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | Default (`embed-runtime`: `ort` `load-dynamic` + `ndarray`) | ONNX Runtime `QInt8` + SHA-256-verified `libonnxruntime.so` (`multilingual-e5-small-v1-ort-qint8`) | `-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN`, bounded `<= 4` intra-op threads |
| `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` | Default (`embed-runtime`: `tract-onnx`) or `--no-default-features` (slim zero-weight CI build) | Pure-Rust `tract-onnx` `QInt8` (`multilingual-e5-small-v1-tract-qint8`, `0` C++ FFI) or `DeterministicEmbedder` (`deterministic-fnv1a-v1`) | `+crt-static`, `-Wl,-z,stack-size=2097152` (`PT_GNU_STACK = 2 MiB`) + `mimalloc` (`MI_PURGE_DELAY=0`) |

> [!TIP]
> **SHA-256 Weight Integrity, `CORTEX_EMBEDDER`, Pure-Rust `SpFairseqTokenizer`, Default-Deny `is_neural_e5()` & Zero-Download Fallback:** All `multilingual-e5-small` weights, `sentencepiece.bpe.model`, `word_embeddings.bin`, and Linux GNU `libonnxruntime.so` are stream-verified via pure-Rust FIPS 180-4 SHA-256 (`O_NOFOLLOW | O_NONBLOCK`) against Tier-1 `toolchains.lock.json` before load (failing closed on tamper or placeholder digests), with automatic full-corpus re-embedding on `model_id` change. Set `CORTEX_EMBEDDER=auto|neural|deterministic` (CLI `--embedder` overrides env on `cortex eval`; invalid values exit `64`) to control the local backend across `serve`, `eval`, `consolidate`, `status`, `doctor`, and local CLI engines (with a fail-closed DB-thrash guard refusing mismatched overrides on default `cortex.sqlite` while `cortex serve` is listening). When weights are absent (or `CORTEX_EMBEDDER=deterministic`), `CortexEngine` activates `PreadTableEmbedder` (`pread-table-v1`) or `DeterministicEmbedder` (`deterministic-fnv1a-v1`) with zero network downloads; both return `Embedder::is_neural_e5() == false` (`ADR-0008`), failing closed on passive `Stop`-hook harvesting (`0` writes, surfaced as `passive U-Gate disabled (non-neural)` in `cortex status` / `cortex doctor`) while active MCP `cortex_teach_rule` (6/6 harnesses) and CLI `cortex decide` continue unaffected.

---

## 5. 5-Minute End-to-End Quickstart

Bootstrap CORTEX-OS in a new or existing Git repository:

```bash
# 1. Calibrate the project constitution (_genesis/constitution.yaml) or initialize from a template
#    (Individual developers in team repos set personal ZPD via `cortex calibrate --personal`)
cortex calibrate --defaults
# Or: cortex init --template balanced --write-policy-lock

# 2. Start the local 0600 UDS memory daemon (or manage launchd / systemd via `cortex service install|start|stop|restart`)
cortex serve --verify-local-endpoint &

# 3. Bootstrap all 5 first-class harnesses (+ optional managed .git/hooks/pre-commit & pre-push)
cortex bootstrap --target all --git-hooks

# 4. Record a human-verified architectural decision (prompts for 4-digit /dev/tty presence PIN)
cortex decide \
  --uid ADR-0001 \
  --title 'Database Deletion Policy' \
  --body 'Physical DELETE on nodes and edges is forbidden; use DEPRECATED lifecycle transitions.' \
  --reversibility one_way_door \
  --sensitivity shareable

# 5. Run the stateless Tier 1 PR governance gate (< 120 MB RSS)
cortex ci-check --tier 1 --base HEAD~1 --head HEAD --json

# 6. Execute a subagent task inside OS isolation with secret redaction & closed-loop verification
#    (Release builds require `--runner srt` or `--runner container-use`; `--runner direct-test` is test-only behind `--features unsafe-direct-test`)
cortex orchestrate \
  --runner srt \
  --cmd 'cargo test --workspace' \
  --base HEAD \
  --redact-secrets \
  --json

# 7. Inspect FinOps token savings, verify the BLAKE3 audit ledger, and run preflight diagnostics (DOC-01..DOC-13)
cortex stats tokens --days 30 --json
cortex audit verify --json
cortex doctor --json
```

---

## 6. Supported Agent & IDE Harness Matrix (`cortex bootstrap`)

`cortex bootstrap --target <target> [--git-hooks] [--force-git-hooks]` materializes native configs with `O_NOFOLLOW` symlink protection, generates a universal root `AGENTS.md` (template budget `<= 2.4 KB`; `DOC-08` hard ceiling `< 24 KB`), and installs **3 progressive-disclosure `SKILL.md` bundles** (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`). `cortex doctor` (`DOC-08` & `DOC-09`) validates every harness and MCP config read-only:

| Agent Harness & Binary | `--target` Flag | Generated Layout | Hook Subcommand | Timeout Unit | Lifecycle Hooks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI, Antigravity IDE, Antigravity 2.0) | `antigravity` *(default)* | `.agents/plugins/cortex-os/{plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md, skills/*/SKILL.md}` | `cortex hook-agy` | **Seconds** (`5` / `5` / `20`) | `PreInvocation`, `PreToolUse`, `Stop` |
| **Claude Code** (`claude`) | `claude` | `.mcp.json` + `.claude/{settings.json, CLAUDE.md, skills/*/SKILL.md}` | `cortex hook-claude` | **Seconds** (`5` / `5` / `20`) | `UserPromptSubmit`, `PreToolUse`, `Stop` |
| **Cursor** (`cursor`) | `cursor` | `.cursor/{mcp.json, hooks.json, rules/cortex-os.mdc, rules/cortex-adr.mdc, skills/*/SKILL.md}` | `cortex hook-cursor` | **Seconds** (`5` / `5` / `5` / `5` / `20`) | `beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`, `stop` |
| **OpenCode** (`opencode`) | `opencode` | `opencode.json` + `.opencode/{plugins/cortex-os.ts, skills/*/SKILL.md}` | `cortex hook-opencode` | **Plugin runtime** | `pre-invocation`, `pre-tool-use` (`tool.execute.before`), `stop` |
| **Pi Coding Agent** (`pi`) | `pi` | `.pi/{mcp.json, extensions/cortex-os.ts, skills/*/SKILL.md}` | `cortex hook-pi` | **Extension runtime** | `before-agent` (`before_agent_start`), `pre-tool-use` (`tool_call`), `stop` (`agent_end`) |
| **Enterprise Gemini Legacy** *(Vertex/Classic)* | `gemini-legacy` *(isolated; excluded from `all`)* | `.gemini/{settings.json, GEMINI.md}` + `.gemini/extensions/cortex-os/` | `cortex hook-gemini` | **Milliseconds** (`5000` / `5000` / `20000`) | `BeforeAgent`, `BeforeTool`, `AfterAgent` |

> [!IMPORTANT]
> **Rule Capture Across Harnesses (`ADR-0008` & `ADR-0009`):** MCP **`cortex_teach_rule`** (with optional `supersedes_uid`, `polarity_hint`, and top-3 verified `related_candidates`) is the **primary rule-capture channel across all 6/6 harnesses** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) in any language. Passive `Stop`-hook transcript harvesting acts only as a **secondary safety net on supported harnesses** and fails closed (`0` writes) whenever genuine `multilingual-e5-small` (`Embedder::is_neural_e5()`) is unavailable.
>
> **Google Antigravity (`agy`) `/mcp` Discovery Rule:** `agy` discovers MCP servers from `.agents/plugins/cortex-os/mcp_config.json`—not `.gemini/settings.json`. Run `cortex bootstrap --target antigravity` (or `--target all`), commit the generated `.agents/` directory to Git `HEAD`, and launch `agy` in a shell where `cortex` is on `PATH` (or pass `--pin-bin` during bootstrap).

---

## 7. Documentation Map

- **[Product Introduction & Getting Started Guide](docs/product-overview-and-getting-started.md):** 30-second pitch, Before vs. After daily crisis stories, 4 pillars, tool comparison matrix, **Greenfield** 3-minute setup (`DOC-01..DOC-13`, `5` Exocortex MCP tools), **Brownfield** monorepo zero-disruption onboarding, and FAQ.
- **[Team & Multi-Discipline Governance Guide](docs/team-and-multi-discipline-governance.md):** Authoritative `ADR-0003`..`ADR-0006` playbook covering Enforcement Plane (L1–L3) vs. non-authoritative Personal Cognitive Plane (`$CORTEX_HOME/profile.yaml`), `policy.lock.json` `schema_version: "1.1"` (`9/9` runtime `PolicyControls`, `DOC-13`), `_genesis/maintainers.toml` domain-scoped RBAC & `[[approval_policies]]` veto rules, multi-sig Git ADRs (`cortex_sigs`), `.cortex-pack/*.pack` vs. `RulePackManifest` comparison, and cross-discipline context-driven activation (`path_globs`, `active_paths`, `changed_files`).
- **[Architecture & Internal Mechanics](docs/architecture-and-internals.md):** 3-tier `CommandInitPolicy` (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`), `crates/cortex-sys` FFI isolation (`#![forbid(unsafe_code)]` across core/admin/cli), Dual-SQLite Migration v5 (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, building on v4 `UNIQUE(namespace, uid)` + `PRAGMA auto_vacuum = INCREMENTAL` + per-namespace `scip_meta` with Tier-2 `shadow_rule_candidates`, `pending_hitl_mutations.{supersedes_uid,related_candidates_json}`, `CONSTITUTIONAL`-immune `trg_nodes_guard_verified_hitl`, 4-path unified atomic `SUPERSEDES`, and dormant `node_access_counts`/`outbox_queue` per `ADR-0009`), `events.sqlite` queue & end-to-end `BLAKE3` `audit_ledger`, overflow-safe lock-free `ArcSwap<ActiveSnapshot>` + `DeltaOverlay` + bounded min-heap `topk` + `IVF` (`>= 10k` nodes), `CXSNAP34` binary snapshots, real triple-target neural `multilingual-e5-small` (`candle-core` Accelerate / `ort` QInt8 / `tract-onnx` QInt8 + `SpFairseqTokenizer` + `toolchains.lock.json` SHA-256 + default-deny `Embedder::is_neural_e5()`), `1200`-token BPE budget with live `path_globs` `1.25x` boost & delta dedup, stat-validated cache & bounded 3-hop SCIP Chess Critic, language-agnostic **U-Gate v2** (`ADR-0008`: `0` static language files + compile-time pure-Rust `DecisionHead` + 4-outcome `UGateV2Decision` + fail-safe `EscalateConflict`), `policy.lock.json` v1.1 strictness ratchet, `ADR-0004` RBAC/veto/`cortex_sigs` + atomic `md_sync` downgrade, `Cortex Relay` E2EE sync & post-`200 OK` DEK crypto-shredding, and `Stateless Read-Only` offline fallback.
- **[Features & Full CLI Reference](docs/features-and-cli-guide.md):** 3-tier `CommandInitPolicy` (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`), complete subcommand and flag reference (`serve`, `service install|uninstall|status|start|stop|restart`, `upgrade --restart-service`, `policy show|verify|reseal|protect|relax-default|ci-block-tier2a|sign`, `grant approve|add|review|list|revoke|prune` incl. bounded `git switch -c`, `recall --active-path`, `status`, `mcp-stdio`, `init --contributor|--template|--parent-policy|--write-policy-lock`, `calibrate --personal|--project --force|--cortex-home`, `decide --uid|--signer|--sign-key`, `approve --quorum|--supersede`, `reject --signer`, `adr stamp|veto|supersede|adopt|revoke|add|lint|update|audit|site`, `spec to-adr`, `devcontainer init`, `tui`, `ui`, `stats tokens`, `gc`, `relay serve`, `sync push|pull|shred --signer|--sign-key|--veto`, `audit verify|export`, `consolidate` shadow pruning/staging, `export-rule`, `rules lint|pack`, `outbox list|resolve --workspace`, `feedback --from-sarif`, `bootstrap --git-hooks`, `hook-*`, `scip`, `critic`, `synthesize-rule`, `ci-check`, `orchestrate --worktree|--from-sarif|--resume|--redact-secrets`, `toolchain`, `doctor`, `eval --embedder` + `CORTEX_EMBEDDER=auto|neural|deterministic`), canonical exit codes (`0`, `1`, `64..81`), `+0 MB` Exocortex MCP tools (`5` tools) & 5 `prompts/list` workflow prompts, exact `DIL-01..12` calibration table (`DIL-09` A=`en`/B=`tr`), bounded `.cortex-pack` `3-Hop` Chess Critic, and Blind Dual-Agent AST rule synthesis.
- **[Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md):** Full 5-harness configuration & hook contracts (**Google Antigravity**, **Claude Code**, **Cursor** with `cortex-adr.mdc`, **OpenCode**, **Pi Coding Agent** + `--target gemini-legacy` note), **6-harness owning-harness-only internal runtime path policy** (`ADR-0005` §4), `strictly_local` prompt-hook notice (`H7`), `PreToolUse` read-tool matchers & live `active_paths` forwarding across all 6 harnesses, cross-harness `session_id` forwarding, managed `.git/hooks/pre-commit` & `pre-push` (`--git-hooks`), non-destructive `cortex upgrade` (incl. `--restart-service`, `.cortex/managed.lock.json`, out-of-tree `$CORTEX_HOME/upgrades/<ws_stem>/`, `policy.lock.json` v1.0→v1.2 with `parent_controls_floor` preservation), universal `AGENTS.md` + 3 `SKILL.md` bundles, GitHub Actions `cortex ci-check` (`git cat-file --batch` Tier 1 + `4`-rule rename reconciliation + Tier 2 `RISK-019-SCIP` + `SARIF 2.1.0`; **rollout note:** upgrade pinned `vars.CORTEX_CI_IMAGE` to `v3.10.0+` BEFORE committing a `v1.2` `policy.lock.json`), `SCIP` OS sandboxes & `cortex devcontainer init`, `cortex orchestrate`, `cortex service`, and `DOC-01..DOC-13` diagnostics (`DOC-05` `Node.js >= 18 LTS` + `CORTEX_EMBEDDER`).
- **[Epistemic Acceptance Gates & Team ADR Governance](docs/epistemic-acceptance-gates.md):** Trust hierarchy (`PROVISIONAL` -> `HUMAN_VERIFIED` -> `CONSTITUTIONAL`), `Migration v5` (`3.5.0-FINAL`, `user_version = 5`, building on v4 `ADR-0005`), Tier-2 `shadow_rule_candidates` (`AC-06.1` subagent quarantine), 4-path unified atomic `SUPERSEDES` (`ADR-0009`), mandatory typed `ApprovalAttestation`, `/dev/tty` 4-digit human presence PIN, `ADR-0002` 4-Tier scoped access grants (`cortex grant`), `ADR-0003`/`ADR-0011` Enforcement vs. Cognitive Plane separation & `policy.lock.json` v1.1/v1.2 (`13` controls incl. custom repo path tiers & `parent_controls_floor`, `DOC-13`), `ADR-0004` domain-scoped RBAC/veto, multi-sig `cortex_sigs`, atomic `md_sync` downgrade, `relay_sync` constitutional lock, uniform quorum-1 unsigned-TTY closure across all 10 surfaces, language-agnostic **U-Gate v2** (`ADR-0008`: `0` static language files, compile-time pure-Rust `DecisionHead`, default-deny `Embedder::is_neural_e5()`, 4-outcome `UGateV2Decision` + fail-safe `EscalateConflict`), hook/PR enforcement gates (`EXIT 78/79/80`), `DOC-09..DOC-13`, and `offline_smoke` vs. `neural_semantic` `cortex eval --embedder` benchmarks (`eval/ugate_v2_multilingual_benchmark.json`).
- **[Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md):** Complete security reference covering threat model, principal separation, `crates/cortex-sys` FFI isolation (`#![forbid(unsafe_code)]`), `ADR-0002`/`ADR-0010`/`ADR-0011` 4-Tier scoped access grants (`TM-01..TM-34`, exact CORTEX path SSOT, user-configurable `PolicyControls v1.2` custom Tier-1/Tier-2A/relaxed-default paths, `parent_controls_floor`, bounded `git switch -c`, human-only `cortex policy` CLI, `Stop`-hook `HEAD ∪ worktree` `strictest_union`, `orchestrate` quarantine & `CORTEX_CI_IMAGE` rollout order), `ADR-0003` `policy.lock.json` & non-authoritative `PersonalProfile`, `ADR-0004` domain-scoped RBAC/veto & multi-sig `cortex_sigs`, `ADR-0005` SQLite HITL triggers, typed `ApprovalAttestation`, layered OS peer ancestry (`C2`) & 6-harness owning-harness-only runtime isolation (`H5`), `strictly_local` prompt-hook notice (`H7`), hardened PreToolUse shell/patch/suppression scanning, authenticated `cortex ui` & sanitized `cortex tui`, HTTPS/strict HTTP/1.1 `Cortex Relay` with constitutional lock, default-on allowlist secret proxy & macOS Seatbelt / Linux `bwrap --clearenv` SCIP sandboxes, and fail-closed CI/`DOC-09..13`/`rules pack`/`adr audit` gates.
- **[4-Layer Versioning & Release Engineering](docs/versioning-and-release-architecture.md) & [Changelog](CHANGELOG.md):** Two-Axis Single Source of Truth (`Cargo.toml` SemVer vs. `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`), `crates/cortex-sys`, `build.rs` Git provenance, English `cliff.toml`, and `mise` release & modularity tasks (`version-check`, `next-version`, `release-prep`, `check-modularity`).
- **[Architecture Decision Records](docs/adr/):** Sealed `ADR-0001` (`cortex upgrade`), `ADR-0002` (`cortex grant`), `ADR-0003` (multi-developer governance & `policy.lock.json` v1.1), `ADR-0004` (domain-scoped RBAC & multi-sig ADRs), [ADR-0005](docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) (Migration v4, strict governance, layered ancestry & 6-harness boundaries), [ADR-0006](docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md) (triple-target neural runtime, `StatelessZeroDb` guard & `crates/cortex-sys`), [ADR-0007](docs/adr/ADR-0007-pinned-model-installer-and-lockfile-trust-root.md) (pinned model installer & embedded lockfile trust root), [ADR-0008](docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md) (language-agnostic U-Gate v2, compile-time pure-Rust `DecisionHead` & `Embedder::is_neural_e5()`), [ADR-0009](docs/adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md) (Schema v5 `3.5.0-FINAL`, Tier-2 `shadow_rule_candidates`, unified 4-path atomic `SUPERSEDES` & 6/6-harness primary `cortex_teach_rule`), [ADR-0010](docs/adr/ADR-0010-exact-cortex-path-ssot-and-zero-collision-defaults.md) (exact CORTEX path SSOT, zero-collision `NormalWorkspace` defaults, Protected-Ancestor/cwd/glob/`--no-renames` hardening), and [ADR-0011](docs/adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md) (user-configurable repo path policy `policy.lock.json` v1.2, `parent_controls_floor` ratchet, human-only `cortex policy` CLI & bounded `git switch -c`).
- **[Hands-On Antigravity (`agy`) Demo Lab](docs/antigravity-demo-reproduction-guide.md):** Step-by-step reproducible microservice sandbox (9 hands-on experiments) exercising all 5 Exocortex MCP tools, hooks, scoped grants, `ci-check`, `critic`, `orchestrate`, and `cortex upgrade`.
