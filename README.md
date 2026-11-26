# CORTEX-OS

**Local-First Hybrid Cognitive Exocortex (`MCP Exocortex`), External-Isolation Meta-Harness, and Two-Tier Stateless PR Governance Kernel**

- **Product / Binary Version (`SemVer`):** `3.7.1` (`Cargo.toml` Single Source of Truth · [Changelog](CHANGELOG.md) · Storage & Wire Schema: `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`)
- **Rust Toolchain:** `rust-version = "1.100"` (`edition = "2024"`, `mise.toml`: `rust = "1.100.0"`, `node = "26.13.1"`, `pnpm = "10.26.0"`, `python = "3.15.2"`, `go = "1.27.4"`, `#![forbid(unsafe_code)]` across `cortex-cli`)
- **Verified Benchmark Baseline:** Workspace test suite passing (`cortex-cli` + `cortex-core` + `cortex-admin`), `1.64%` false-positive rate across the `120`-PR pilot benchmark (`<= 5.0%` ceiling) with `100%` suppression and policy-tamper capture
- **License:** `Apache-2.0` ([LICENSE](LICENSE)) · [Contributing Guide](CONTRIBUTING.md)

> [!TIP]
> **New to CORTEX-OS?** Start with the **[Product Introduction & Getting Started Guide](docs/product-overview-and-getting-started.md)** for a jargon-free overview, tool comparison matrix, 3-minute **Greenfield** setup, and zero-disruption **Brownfield** monorepo adoption roadmap.

---

## Open-Core Red-Line Pledge

CORTEX-OS is built on an explicit, permanent open-core commitment:

> **The local kernel, `HITL` epistemic safety, live lifecycle hooks (`EXIT 78` / `EXIT 79`), `cortex orchestrate`, self-hosted CI `cortex ci-check` (both Tier 1 and Tier 2), and the self-hosted `Cortex Relay` (`cortex relay serve` + `cortex sync`) are permanently free under `Apache-2.0` (`$0`, zero telemetry, zero cloud account required).**

Your architecture, codebase, SQLite memory, and `SCIP` symbol graphs stay on your workstation and your own infrastructure. Per Constitutional Axiom **`AX-003`** (local-first & self-hosted core/relay architecture), multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting remain excluded from the CORTEX-OS core and relay binary.

---

## 1. Executive & Engineering Summary

**CORTEX-OS** is a single-binary Rust engineering kernel that deterministically eliminates **context rot**, **architectural drift**, **subagent policy/secret tampering**, and **LLM self-corroboration hallucinations** in AI-assisted software engineering.

Without requiring heavy server infrastructure or external vector databases, it operates across four complementary pillars:

1. **Local-First Hybrid Cognitive Exocortex (`cortex serve` + `cortex mcp-stdio`):** Strictly separates the **Enforcement Plane** (`_genesis/constitution.yaml` project axioms + `guardian_watch`, `_genesis/maintainers.toml` domain-scoped RBAC/veto, `policy.lock.json` `schema_version: "1.1"` sealing `constitution`, recursive `.cortex/rules/**`, `maintainers.toml`, and `.cortex-pack/*.pack` across 9/9 runtime `PolicyControls` per `ADR-0003`/`ADR-0004`) from the non-authoritative **Personal Cognitive Plane** (`$CORTEX_HOME/profile.yaml`, fallback `~/.cortex/profile.yaml`, read-only per-request overlay in `cortex serve` carrying only personal `identity`, `mastery`, and `active_growth` — never `guardian_watch` or `axioms`). Combines human-verified multi-sig Architectural Decision Records (`docs/adr/*.md` with frontmatter `path_globs`, `risk_tags`, `supersedes`, and `cortex_sigs`), live MCP/hook `active_paths`/`changed_files` scoping (`1.25x` RRF boost + workspace-scoped SCIP 1-hop `limit = 32` + `MAX_ACTIVE_PACKS = 2` non-evictable `STRICT` Security slot), revoked decisions (`<revoked_decisions>`), active scoped access grants (`<active_grants>`), and `SCIP` symbol graphs in dual-SQLite (`cortex.sqlite` + `cortex_code.sqlite` + separate `events.sqlite` queue & tamper-evident `BLAKE3` `audit_ledger`) backed by lock-free `ArcSwap<ActiveSnapshot>` `RCU` memory (`CXSNAP34` binary snapshots). Connects to all 5 first-class agent harnesses over a `0600` Unix Domain Socket (`UDS`) and a `+0 MB` RAM `cortex mcp-stdio` bridge (**5 Exocortex MCP tools** including `cortex_request_access` + 5 `prompts/list` workflow prompts)—with automatic **Stateless Read-Only** offline fallback from `_genesis/constitution.yaml` and stamped `docs/adr/*.md` (plus a once-per-session offline notice when no local snapshot exists).
2. **Two-Tier Stateless Team PR Gate (`cortex ci-check`):** Pairs a zero-model, zero-SQLite **Tier 1** in-process `ast-grep-core` gate (`StatelessZeroModel`, `< 120 MB` RSS, `git cat-file --batch` pipeline, `P95 <= 8s` warm local binary / `< 15s` CI container) with a **Tier 2** semantic reachability gate (`RISK-019-SCIP` `<= 5`-hop path analysis, sharded SCIP graph merging via `--base-scip-shard`/`--head-scip-shard`, `P95 < 90s`, `SARIF 2.1.0`).
3. **External-Isolation Meta-Harness (`cortex orchestrate`):** Executes subagent tasks (`agy`, `claude`, `codex`, `opencode run`, `pi -p`) inside read-only staged (`0400`) `srt` (Anthropic Sandbox Runtime) or `UID 1000` `container-use` sandboxes (with optional `--worktree` detached Git worktrees, `--from-sarif` repair seeding, `--resume` `0600` checkpoint continuation, and default-on strict allowlist secret redaction `--redact-secrets` / `--allow-secret-env` with bounded UTF-8-safe capture). Immediately upon completion, it runs closed-loop `Tier 1` verification and project tests over a temporary `GIT_INDEX_FILE` snapshot, tripping a circuit breaker (`EXIT 81`, `NEEDS_HUMAN_INTERVENTION`) after at most `2` automated repair retries.
4. **Self-Hosted E2EE Team Sync, Audit Ledger & Admin Surfaces (`cortex relay`, `sync`, `audit`, `rules pack`, `adr site`, `consolidate`, `tui`, `ui`):** Synchronizes `shareable`/`public` architectural memory across teammates via a self-hosted HTTP/1.1 `Cortex Relay` (`relay.sqlite`, mandatory `https://` for non-loopback clients, `0600` `--token-file` / `CORTEX_RELAY_TOKENS`, strict HTTP/1.1 framing) with pure-Rust `BLAKE3` XOF + Encrypt-then-MAC E2EE envelopes, per-project DEK cryptographic shredding (`cortex sync shred` with quorumed `RedactedTombstone`), M-of-N maintainer quorum verification, and split-brain conflict branching (`::conflict::`, never silent LWW)—complemented by a tamper-evident `BLAKE3` hash-chained `audit_ledger` (`cortex audit verify|export`), signature-required-by-default acceptance-tested rule/ADR cartridges (`cortex rules pack verify|install`, `--allow-unsigned` opt-in), a zero-CDN static ADR portal (`cortex adr site`), memory consolidation analysis (`cortex consolidate`), an ANSI/Bidi-sanitized 4-tab terminal dashboard (`cortex tui`), and an authenticated loopback-only WebAuthn/PIN admin console (`cortex ui` with memory-only `X-Cortex-CSRF`/Bearer auth on all `/api/*`).

---

## 2. Core Problems Solved

| Problem Class | Classic Agent Failure Mode | CORTEX-OS Deterministic Solution |
| :--- | :--- | :--- |
| **`/compact` Context Amnesia** | Long sessions compact the context window, causing agents to forget architectural constraints and re-implement revoked patterns. | Before prompts (`PreInvocation` / `UserPromptSubmit` / `beforeSubmitPrompt` / `before_agent_start`), `FTS5 BM25 + 384d multilingual-e5-small + 2-Hop Graph + RRF (k=60)` (with live frontmatter `path_globs` + MCP/hook `active_paths` `1.25x` boosting and `IVF` cluster acceleration at `>= 10,000` nodes) injects active and `<= 20%` query-relevant `<revoked_decisions>` inside a `1200`-token TR/EN-aware BPE budget with compaction-aware post-budget `(session_id, uid, wal_seq)` delta deduplication (`SessionDedupCache` & stateless offline `.seen`) and a `128-bit` CSPRNG / keyed-`BLAKE3` nonce XML envelope. |
| **Architectural Drift & Short-Wrapper Trap** | Rule violations and regressions hidden behind file moves or small helper wrappers slip into `main`. | `Tier 1` applies `4`-rule Kuhn-Munkres `AST` rename reconciliation (`Jaccard >= 0.80`, `min_ast_nodes >= 15`, `min_normalized_tokens >= 25`) across recursive `.cortex/rules/**` to tolerate legacy moves while blocking the `87.1%` short-wrapper trap; `Tier 2` verifies `SCIP` call paths (including sharded monorepo `.scip` graphs). |
| **Policy Tampering & Secret Leakage** | Agents edit their own rules (`AGENTS.md`, `.cortex/rules`), hooks, or `.env` files—or run `cortex approve` / `gh pr edit` label bypasses—to force green checks. | `< 15 ms` stateless `PreToolUse` / `beforeMCPExecution` / `tool.execute.before` / `tool_call` hooks (`POSIX namei` parent-symlink resolver + hardened shell lexer, two-tier secret read-protection including `.git/cortex/ws_cap.token`, and recursive MCP payload extraction), `policy.lock.json` v1.1 `BLAKE3` strictness ratchets (`9/9` runtime `PolicyControls` + `DOC-13`), comment-aware suppression scanning with `-U0` head-blob lookup, and `ci-check` / default-on `orchestrate --redact-secrets` enforce `EXIT 78` / `79` and scan MCP configs via `DOC-09`. |
| **LLM Self-Corroboration** | A subagent's flawed assumption is written directly as a permanent `HUMAN_VERIFIED` team rule, poisoning future sessions. | OS peer ancestry `CORTEX_ORIGIN_TRACE_ID` inspection (Linux `/proc` & macOS `sysctl`) and SQLite `Migration v1..v3` `INSERT` + residual-column `UPDATE` HITL triggers quarantine all agent outputs, external `cortex adr add\|update` imports, EARS `spec to-adr` drafts, and `rules pack install` cartridges as `PROVISIONAL` + `local_only` (`decide`/`approve`/`adr adopt` also default to `local_only`). Promotion to `HUMAN_VERIFIED` requires physical `/dev/tty` 4-digit CSPRNG PIN verification (zero production test bypasses), bound WebAuthn UV (`cortex ui`), or Ed25519 SSHSIG multi-sig (`cortex_sigs`) & domain-scoped RBAC/veto verification (`_genesis/maintainers.toml`, `ADR-0004` closing unsigned `/dev/tty` at quorum 1 across all 10 surfaces whenever `maintainers.toml` exists). |

> [!IMPORTANT]
> No AI agent in CORTEX-OS can ever directly create a `HUMAN_VERIFIED` or `CONSTITUTIONAL` node, physically delete records (`PHYSICAL_DELETE_FORBIDDEN`), or relax governance rules. Epistemic authority always remains at the local human terminal.

---

## 3. System Architecture

The diagram below illustrates the end-to-end interaction across the **5 first-class agent harnesses** (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi Coding Agent**), the `0600` local `UDS` daemon, dual-SQLite + `events.sqlite` + lock-free `RCU` memory, and stateless `CI / Orchestrate` gates:

```mermaid
flowchart TD
    subgraph Harnesses["5 First-Class Agent Harnesses (+ Universal Root AGENTS.md & SKILL.md)"]
        AGY["Google Antigravity (agy CLI / IDE / 2.0)"]
        CLD["Claude Code (.mcp.json + .claude)"]
        CUR["Cursor (.cursor/mcp.json + hooks.json)"]
        OCD["OpenCode (opencode.json + .opencode/plugins)"]
        PI["Pi Coding Agent (.pi/mcp.json + .pi/extensions)"]
    end

    subgraph Bridges["Zero-Model Bridges (StatelessZeroModel)"]
        MCP["cortex mcp-stdio (+0 MB RAM, JSON-RPC 2.0, Compact JSON)"]
        HAGY["cortex hook-agy (PreInvocation / PreToolUse / Stop)"]
        HCLD["cortex hook-claude (UserPromptSubmit / PreToolUse / Stop)"]
        HCUR["cortex hook-cursor (beforeSubmitPrompt / beforeShellExecution / beforeMCPExecution / preToolUse / stop)"]
        HOCD["cortex hook-opencode (pre-invocation / pre-tool-use / stop)"]
        HPI["cortex hook-pi (before-agent / pre-tool-use / stop)"]
    end

    subgraph Daemon["Cognitive Kernel Daemon (cortex serve + Offline Stateless Fallback)"]
        UDS["0600 UDS + EUID/PID Ancestry + ws:<blake3> ws_cap.token"]
        UGATE["Bilingual U-Gate (EN/TR Polarity + J_stem Routing)"]
        RCU["ArcSwap ActiveSnapshot + 1024-Slot DeltaOverlay + Bounded Min-Heap"]
        EMB["multilingual-e5-small (384d pread / DeterministicEmbedder Fallback)"]
        RET["1200-tok TR/EN BPE Budget + Post-Budget Delta Dedup + CSPRNG XML"]
    end

    subgraph Storage["Storage, Code Graph, Audit Ledger & Self-Hosted Relay"]
        DB1["cortex.sqlite (WAL + 4 PRAGMA + Migration v1..v3 HITL Triggers)"]
        DB2["cortex_code.sqlite (Namespace + Egress Isolated SCIP + scip_symbols_fts)"]
        EVDB["events.sqlite (EventsStore + BLAKE3 audit_ledger + JSONL Queue)"]
        SNAP["snapshot.bin (CXSNAP34 Binary + Keyed BLAKE3 MAC)"]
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

# 2. Run workspace tests (cortex-core + cortex-cli + cortex-admin)
mise exec -- cargo test --workspace

# 3. Build the release binary
mise exec -- cargo build --release

# 4. Install the binary onto PATH (optional)
install -m 0755 ./target/release/cortex ~/.local/bin/cortex
```

### Triple-Target Compilation & Quantization Matrix

| Target Triple | Cargo Feature Flags | Embedding Runtime & `model_id` | Linker & Memory Hardening |
| :--- | :--- | :--- | :--- |
| `aarch64-apple-darwin` | Default (`embed-runtime`: `cfg(target_os = "macos")` -> `candle-core` Accelerate) | Pure-Rust `pread` `IEEE 754 binary16` (`multilingual-e5-small-v1-f16`) | Native Apple Silicon Mach-O, zero `mmap` (`SIGBUS` immunity) |
| `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | Default (`embed-runtime`: `cfg(target_env = "gnu")` -> `ort`) | ONNX Runtime `QInt8` (`multilingual-e5-small-v1-ort-qint8`) | `-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN` |
| `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` | Default (`embed-runtime`: `tract-onnx`) or `--no-default-features --features ci-slim` | Pure-Rust `tract-onnx` `QInt8` (`multilingual-e5-small-v1-tract-qint8-opset14`) | `+crt-static`, `-Wl,-z,stack-size=2097152` (`PT_GNU_STACK = 2 MiB`) + `mimalloc` (`MI_PURGE_DELAY=0`) |

> [!TIP]
> **Signed Weights & Zero-Download Fallback:** Signed `multilingual-e5-small` toolchain weights are verified against `toolchains.lock.json` (`SHA-256`) and loaded via `pread` (`CORTEX_EMBED_WEIGHTS_PATH` or `<db_parent>/toolchains/multilingual-e5-small/`). When weights are absent (such as OSS contributor forks or air-gapped quickstarts), `CortexEngine` seamlessly falls back to `DeterministicEmbedder` with zero network downloads.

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

`cortex bootstrap --target <target> [--git-hooks] [--force-git-hooks]` materializes native configs with `O_NOFOLLOW` symlink protection, generates a universal root `AGENTS.md` (`<= 2.4 KB`), and installs **3 progressive-disclosure `SKILL.md` bundles** (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`). `cortex doctor` (`DOC-08` & `DOC-09`) validates every harness and MCP config read-only:

| Agent Harness & Binary | `--target` Flag | Generated Layout | Hook Subcommand | Timeout Unit | Lifecycle Hooks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI, Antigravity IDE, Antigravity 2.0) | `antigravity` *(default)* | `.agents/plugins/cortex-os/{plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md, skills/*/SKILL.md}` | `cortex hook-agy` | **Seconds** (`5` / `5` / `20`) | `PreInvocation`, `PreToolUse`, `Stop` |
| **Claude Code** (`claude`) | `claude` | `.mcp.json` + `.claude/{settings.json, CLAUDE.md, skills/*/SKILL.md}` | `cortex hook-claude` | **Seconds** (`5` / `5` / `20`) | `UserPromptSubmit`, `PreToolUse`, `Stop` |
| **Cursor** (`cursor`) | `cursor` | `.cursor/{mcp.json, hooks.json, rules/cortex-os.mdc, rules/cortex-adr.mdc}` | `cortex hook-cursor` | **Seconds** (`5` / `5` / `5` / `5` / `20`) | `beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`, `stop` |
| **OpenCode** (`opencode`) | `opencode` | `opencode.json` + `.opencode/{plugins/cortex-os.ts, skills/*/SKILL.md}` | `cortex hook-opencode` | **Plugin runtime** | `pre-invocation`, `pre-tool-use` (`tool.execute.before`), `stop` |
| **Pi Coding Agent** (`pi`) | `pi` | `.pi/{mcp.json, extensions/cortex-os.ts, skills/*/SKILL.md}` | `cortex hook-pi` | **Extension runtime** | `before-agent` (`before_agent_start`), `pre-tool-use` (`tool_call`), `stop` (`agent_end`) |
| **Enterprise Gemini Legacy** *(Vertex/Classic)* | `gemini-legacy` *(isolated; excluded from `all`)* | `.gemini/{settings.json, GEMINI.md}` + `.gemini/extensions/cortex-os/` | `cortex hook-gemini` | **Milliseconds** (`5000` / `5000` / `20000`) | `BeforeAgent`, `BeforeTool`, `AfterAgent` |

> [!IMPORTANT]
> **Google Antigravity (`agy`) `/mcp` Discovery Rule:** `agy` discovers MCP servers from `.agents/plugins/cortex-os/mcp_config.json`—not `.gemini/settings.json`. Run `cortex bootstrap --target antigravity` (or `--target all`), commit the generated `.agents/` directory to Git `HEAD`, and launch `agy` in a shell where `cortex` is on `PATH` (or pass `--pin-bin` during bootstrap).

---

## 7. Documentation Map

- **[Product Introduction & Getting Started Guide](docs/product-overview-and-getting-started.md):** 30-second pitch, Before vs. After daily crisis stories, 4 pillars, tool comparison matrix, **Greenfield** 3-minute setup (`DOC-01..DOC-13`, `5` Exocortex MCP tools), **Brownfield** monorepo zero-disruption onboarding, and FAQ.
- **[Team & Multi-Discipline Governance Guide](docs/team-and-multi-discipline-governance.md):** Authoritative `ADR-0003` & `ADR-0004` playbook covering Enforcement Plane (L1–L3) vs. non-authoritative Personal Cognitive Plane (`$CORTEX_HOME/profile.yaml`), `policy.lock.json` `schema_version: "1.1"` (`9/9` runtime `PolicyControls`, `DOC-13`), `_genesis/maintainers.toml` domain-scoped RBAC & `[[approval_policies]]` veto rules, multi-sig Git ADRs (`cortex_sigs`), `.cortex-pack/*.pack` vs. `RulePackManifest` comparison, and cross-discipline context-driven activation (`path_globs`, `active_paths`, `changed_files`).
- **[Architecture & Internal Mechanics](docs/architecture-and-internals.md):** Dual-SQLite `4 PRAGMA` `WAL` schema (`cortex.sqlite` + `cortex_code.sqlite` with `scip_symbols_fts` & `schema_migrations` `v1..v3`), `events.sqlite` queue & `BLAKE3` hash-chained `audit_ledger`, lock-free `ArcSwap<ActiveSnapshot>` + `DeltaOverlay` + bounded min-heap `topk` + `IVF` (`>= 10k` nodes), `CXSNAP34` binary snapshots, `pread` `multilingual-e5-small` + `DeterministicEmbedder` fallback, `1200`-token TR/EN BPE budget with live frontmatter `path_globs` + `active_paths` `1.25x` boost & `(session_id, uid, wal_seq)` delta dedup, `$CORTEX_HOME/profile.yaml` per-request overlay, `MAX_ACTIVE_PACKS = 2` non-evictable `STRICT` Security slot + `dropped_packs`, workspace-scoped SCIP 1-hop (`limit = 32`), recursive `.cortex/rules/**`, `policy.lock.json` v1.1 strictness ratchet, `ADR-0004` RBAC/veto/`cortex_sigs`, `Cortex Relay` E2EE sync & DEK crypto-shredding, and `Stateless Read-Only` offline fallback.
- **[Features & Full CLI Reference](docs/features-and-cli-guide.md):** `CommandInitPolicy` (`StatelessZeroModel` vs. `LazyStatefulAllowed`), complete subcommand and flag reference (`serve`, `service install|uninstall|status|start|stop|restart`, `upgrade`, `grant approve|add|list|revoke|review|prune`, `recall --active-path`, `status`, `mcp-stdio`, `init --contributor|--template|--parent-policy|--write-policy-lock`, `calibrate --personal|--project --force|--cortex-home`, `decide --uid|--signer|--sign-key`, `approve --quorum`, `reject --signer`, `adr stamp|veto|supersede|adopt|revoke|add|lint|update|audit|site`, `spec to-adr`, `devcontainer init`, `tui`, `ui`, `stats tokens`, `gc`, `relay serve`, `sync push|pull|shred --signer|--sign-key|--veto`, `audit verify|export`, `consolidate`, `export-rule`, `rules lint|pack`, `outbox`, `feedback --from-sarif`, `bootstrap --git-hooks`, `hook-*`, `scip`, `critic`, `synthesize-rule`, `ci-check`, `orchestrate --worktree|--from-sarif|--resume|--redact-secrets`, `toolchain`, `doctor`, `eval`), canonical exit codes (`0`, `1`, `64..81`), `+0 MB` Exocortex MCP tools (`5` tools incl. `cortex_request_access`, `active_paths`, `changed_files`) & 5 `prompts/list` workflow prompts, exact `DIL-01..12` calibration table (`DIL-09` A=`en`/B=`tr`), `.cortex-pack` `3-Hop` Chess Critic, and Blind Dual-Agent AST rule synthesis.
- **[Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md):** Full 5-harness configuration & hook contracts (**Google Antigravity** with `DF-01` minimal wire decision, **Claude Code**, **Cursor** with `cortex-adr.mdc`, **OpenCode**, **Pi Coding Agent** + `--target gemini-legacy` note), v3.6.0 `PreToolUse` read-tool matchers & live `active_paths` forwarding across all 6 harnesses, cross-harness `session_id` forwarding, managed `.git/hooks/pre-commit` & `pre-push` (`--git-hooks`), non-destructive `cortex upgrade` (`.cortex/managed.lock.json` + out-of-tree `$CORTEX_HOME/upgrades/<ws_stem>/` + `policy.lock.json` v1.0→v1.1), universal `AGENTS.md` + 3 `SKILL.md` bundles, GitHub Actions `cortex ci-check` (`git cat-file --batch` Tier 1 + `4`-rule rename reconciliation + Tier 2 `RISK-019-SCIP` with `--base-scip-shard`/`--head-scip-shard` + `SARIF 2.1.0`), `SCIP` OS sandboxes & `cortex devcontainer init`, `cortex orchestrate` (`srt 0400`, `container-use UID 1000`, `--worktree`, `--from-sarif`, `--resume`, `--redact-secrets`), `cortex service install|uninstall|status|start|stop|restart`, and `DOC-01..DOC-13` diagnostics.
- **[Epistemic Acceptance Gates & Team ADR Governance](docs/epistemic-acceptance-gates.md):** Trust hierarchy (`PROVISIONAL` -> `HUMAN_VERIFIED` -> `CONSTITUTIONAL`), `/dev/tty` 4-digit human presence PIN, `ADR-0002` 4-Tier scoped access grants (`cortex grant`), `ADR-0003` Enforcement vs. Cognitive Plane separation & `policy.lock.json` v1.1 (`9/9` controls, `DOC-13`), `ADR-0004` domain-scoped RBAC/veto, multi-sig `cortex_sigs`, domain-separated veto namespaces, and uniform quorum-1 unsigned-TTY closure across all 10 surfaces, bilingual `U-Gate` acceptance thresholds, hook/PR enforcement gates (`EXIT 78/79/80`), `DOC-09..DOC-13`, and `cortex eval` benchmarks.
- **[Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md):** Complete `v3.7.1` security reference covering threat model, principal separation, `ADR-0002` 4-Tier scoped access grants (`TM-01..TM-34`, `BLAKE3_keyed` MAC + `epoch.lock` + atomic `--once` + `HEAD`-bound `Stop` receipts + 2-step standing grants + `DOC-12`), `ADR-0003` `policy.lock.json` v1.1 (`9/9` controls, `DOC-13`) & non-authoritative `PersonalProfile`, `ADR-0004` domain-scoped RBAC/veto, multi-sig `cortex_sigs`, domain-separated veto namespaces & uniform quorum-1 unsigned-TTY closure across all 10 surfaces, SQLite `Migration v1..v3` HITL triggers, OS peer ancestry (`CORTEX_ORIGIN_TRACE_ID`) & `ws:<blake3>` IPC binding, `cortex_code.sqlite` namespace/egress isolation, PreToolUse multi-hit shell/read-matcher/patch/path/suppression/compaction-dedup hardening, authenticated `cortex ui` & sanitized `cortex tui`, HTTPS/strict HTTP/1.1 `Cortex Relay`, default-on allowlist secret proxy & macOS Seatbelt `(deny default)` / Linux `bwrap --clearenv` SCIP sandboxes, and fail-closed CI/`DOC-09..13`/`rules pack`/`adr audit` gates.
- **[4-Layer Versioning & Release Engineering](docs/versioning-and-release-architecture.md) & [Changelog](CHANGELOG.md):** Two-Axis Single Source of Truth (`Cargo.toml` SemVer `3.7.1` vs. `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`), `build.rs` Git provenance, `cliff.toml`, `release-plz.toml`, and `mise` release tasks.
- **[Hands-On Antigravity (`agy`) Demo Lab](docs/antigravity-demo-reproduction-guide.md):** Step-by-step reproducible microservice sandbox (9 hands-on experiments) exercising all 5 Exocortex MCP tools, hooks, scoped grants, `ci-check`, `critic`, `orchestrate`, and `cortex upgrade`.
