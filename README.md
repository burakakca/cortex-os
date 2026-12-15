# CORTEX-OS

**Local-First Hybrid Cognitive Exocortex (`MCP Exocortex`), External-Isolation Meta-Harness, and Two-Tier Stateless PR Governance Kernel**

- **Product / Schema Version:** `v3.19.1` (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, `policy.lock.json` `schema_version = "1.3"`)
- **Workspace & Policy Links:** [Documentation Index & ADR Registry](docs/README.md) · [Changelog](CHANGELOG.md) · [Contributing Guide](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Apache-2.0 License](LICENSE)
- **Rust Toolchain & Safety:** `rust-version = "1.100"` (`edition = "2024"`, `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli`; all OS-FFI `unsafe` isolated in `crates/cortex-sys`; internal crates `publish = false` per [ADR-0011](docs/adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md))
- **Verified Benchmarks:** Workspace test suite passing across all 4 crates plus the 6-Layer `cortex eval --suite all` benchmark (`recall-e2e`, `scip`, `cognitive`, `guard-redteam`, `agent-ab`) in both `offline_smoke` and `neural_semantic` modes, paired with opt-in local Layer 5 quality telemetry (`cortex stats quality`) and blind LLM A/B runner ([Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md))

> [!TIP]
> **New to CORTEX-OS?** Start with the **[Product Introduction & Getting Started Guide](docs/product-overview-and-getting-started.md)** for a 30-second overview, tool comparison matrix, canonical installation, and 3-minute Greenfield / Brownfield setup.

---

## Open-Core Red-Line Pledge

> **The local kernel, `HITL` epistemic safety, live lifecycle hooks (`EXIT 78` / `EXIT 79`), `cortex orchestrate`, self-hosted CI `cortex ci-check` (Tier 1 & Tier 2), and the self-hosted `Cortex Relay` (`cortex relay serve` + `cortex sync`) are permanently free under `Apache-2.0` (`$0`, zero remote/cloud telemetry, zero cloud account required).**

Your architecture, codebase, SQLite memory, and `SCIP` symbol graphs stay on your workstation and your own infrastructure. Multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting remain permanently excluded from the CORTEX-OS core and relay binary *(while Constitutional Axiom `AX-003` enforces the Rule of Three against premature abstractions)*.

---

## 1. Executive Summary

**CORTEX-OS** is a single-binary Rust engineering kernel that deterministically eliminates **context rot**, **architectural drift**, **subagent policy/secret tampering**, and **LLM self-corroboration hallucinations** in AI-assisted software engineering across four pillars:

1. **Local-First Hybrid Cognitive Exocortex (`cortex serve` + `cortex mcp-stdio`):** Separates team enforcement (`_genesis/constitution.yaml`, `_genesis/maintainers.toml` RBAC/veto, and `policy.lock.json` `v1.3` ratchets; see [Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md)) from personal developer preferences (`$CORTEX_HOME/profile.yaml`). Combines hybrid `BM25 + triple-target multilingual-e5-small + 2-Hop Graph` retrieval (`1200`-token TR/EN BPE budget, `## Decision`-first distillation + water-filling slot budgeting + statistical cross-lingual standout gating + clause-level session delta dedup), negation-safe **U-Gate v2** (`ADR-0015`, `ADR-0029`/`ADR-0030` 8-domain multilingual `DecisionHead` & dual-text contract, `cortex_teach_rule` primary + 6/6-harness verified async `Stop`-hook transcript sync per `ADR-0016`; see [Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md)), and `SCIP` graphs in dual-SQLite (`Migration v5`) + lock-free `RCU` with automatic stateless offline fallback ([Architecture & Internal Mechanics](docs/architecture-and-internals.md)).
2. **Two-Tier Stateless Team PR Gate (`cortex ci-check`):** Pairs a zero-DB, zero-model **Tier 1** in-process `ast-grep-core` gate (`< 120 MB` RSS, `git cat-file --batch`, `4`-rule AST rename reconciliation, `policy.lock.json` ratchet) with a **Tier 2** `SCIP` reachability gate (`RISK-019-SCIP` `<= 5`-hop analysis, sharded monorepo graphs, `SARIF 2.1.0`; see [Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md)).
3. **External-Isolation Meta-Harness (`cortex orchestrate`):** Executes subagents (`agy`, `claude`, `codex`, `opencode run`, `pi -p`) inside read-only `0400` `srt` or `UID 1000` `container-use` sandboxes with default-on secret redaction, verifies diffs over a temporary `GIT_INDEX_FILE`, and trips a circuit breaker (`EXIT 81`) after at most `2` automated repair retries.
4. **Self-Hosted E2EE Sync, Audit Ledger & Admin Surfaces (`relay`, `sync`, `audit`, `stats quality`, `rules pack`, `adr site`, `consolidate`, `tui`, `ui`):** Synchronizes `shareable`/`public` memory via a self-hosted HTTP/1.1 `Cortex Relay` with pure-Rust `BLAKE3` E2EE, DEK crypto-shredding, M-of-N quorum verification, and split-brain branching — backed by a tamper-evident `BLAKE3` `audit_ledger`, strictly local `$CORTEX_HOME/metrics.jsonl` quality telemetry (`cortex stats quality`), signed rule cartridges, static ADR portals, and authenticated loopback admin UIs ([Features & Full CLI Reference](docs/features-and-cli-guide.md)).

---

## 2. Core Problems Solved

| Problem Class | Classic Agent Failure Mode | CORTEX-OS Deterministic Solution |
| :--- | :--- | :--- |
| **`/compact` Context Amnesia** | Long sessions compact the context window, dropping architectural constraints and re-introducing retired patterns. | Pre-prompt hooks inject relevant `HUMAN_VERIFIED` decisions (query-guided `## Decision`-first distillation with `omitted_clauses` reporting, water-filling slot budgeting, trust-zone framing) and `<= 20%` `<revoked_decisions>` (with `superseded_by`) within a `1200`-token BPE budget with post-budget clause-level delta dedup and `128-bit` CSPRNG XML envelopes ([Architecture](docs/architecture-and-internals.md)). |
| **Architectural Drift & Short-Wrapper Trap** | Rule regressions hide behind file renames or tiny helper wrappers. | `Tier 1` applies `4`-rule Kuhn-Munkres AST rename reconciliation to tolerate legacy moves while catching short wrappers; `Tier 2` verifies `SCIP` `CALLS` paths ([Integrations](docs/integrations-and-isolation.md)). |
| **Policy Tampering & Secret Leakage** | Agents edit rule/hook files, read `.env*`, or run `cortex approve`/`policy`/`gh pr edit` to bypass checks. | `< 15 ms` `StatelessZeroDb` hooks enforce the universal 4-tier `Tier × Operation` path SSOT (`EXIT 78`), `policy.lock.json` `v1.3` ratchets, inline suppression blocking (`EXIT 79`), zero-I/O search secret-sweep, Clap-derived shell CLI & execution-plane delegation hardening (`ADR-0014`/`0019`–`0022`/`0027`), and allowlist secret redaction ([Security Hardening](docs/security-hardening-and-trust-boundaries.md)). |
| **LLM Self-Corroboration** | A subagent's assumption becomes a permanent team rule, poisoning future sessions. | Layered OS peer ancestry (`cortex-sys::proc`) and SQLite HITL triggers quarantine agent output as `PROVISIONAL` + `local_only` until verified by `/dev/tty` 4-digit PIN, WebAuthn UV, or Ed25519 SSHSIG quorum ([Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md)). |

> [!IMPORTANT]
> No AI agent in CORTEX-OS can ever directly create a `HUMAN_VERIFIED` or `CONSTITUTIONAL` node, physically delete records (`PHYSICAL_DELETE_FORBIDDEN`), or relax governance rules. Epistemic authority always remains at the local human terminal.

---

## 3. System Architecture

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
        UGATE["Negation-Safe U-Gate v2 (ADR-0015/0029/0030 + 6/6-Harness Async Stop Sync ADR-0016 + 8-Domain DecisionHead + Shadow Buffer)"]
        RCU["ArcSwap ActiveSnapshot + Overflow-Safe DeltaOverlay + Bounded Min-Heap"]
        EMB["Triple-Target multilingual-e5-small (candle / ort / tract + Deterministic Fallback)"]
        RET["1200-tok Water-Filling Distillation + Trust-Zone CSPRNG XML + Post-Budget Clause Delta Dedup"]
    end

    subgraph Storage["Storage, Code Graph, Audit Ledger & Self-Hosted Relay"]
        DB1["cortex.sqlite (Migration v5 3.5.0-FINAL + shadow_rule_candidates + Atomic SUPERSEDES)"]
        DB2["cortex_code.sqlite (Per-Namespace scip_meta + Egress-Isolated SCIP + scip_symbols_fts)"]
        EVDB["events.sqlite (EventsStore + End-to-End BLAKE3 audit_ledger + JSONL Queue)"]
        SNAP["snapshot.bin (CXSNAP35 Binary + Keyed BLAKE3 MAC + model_id)"]
        RELAY["relay.sqlite (cortex relay serve HTTPS/0600 --token-file + E2EE sync)"]
    end

    subgraph Gates["Stateless Governance, Isolation & Admin Surfaces"]
        ORCH["cortex orchestrate (srt 0400 / container-use UID 1000 / Default-On Allowlist Secret Proxy)"]
        CI1["cortex ci-check --tier 1 (git cat-file --batch + AST + Rename + policy.lock.json v1.3)"]
        CI2["cortex ci-check --tier 2 (RISK-019-SCIP <= 5 Hop + Shards + SARIF 2.1.0)"]
        SCIPS["Ecosystem SCIP Indexers (macOS Seatbelt Mode A / Linux bwrap --clearenv + OverlayFS)"]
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

## 4. Quick Start

Install the single canonical `cortex` binary via `mise` + `Cargo` (or download a prebuilt release binary) and bootstrap your repository in one pass:

```bash
# 1. Install pinned toolchains and the canonical cortex binary (~/.cargo/bin/cortex)
mise install && mise exec -- cargo install --path crates/cortex-cli --locked --force

# 2. (Optional) Install verified local multilingual-e5-small weights for offline neural recall & passive U-Gate v2
#    (Skip for zero-download setup: CORTEX-OS falls back automatically to DeterministicEmbedder)
cortex toolchain install multilingual-e5-small

# 3. Calibrate the project constitution, start the local daemon, and bootstrap all 5 first-class harnesses
cortex calibrate --defaults
cortex serve --verify-local-endpoint &
cortex bootstrap --target all --git-hooks

# 4. Record a verified architectural decision (/dev/tty 4-digit PIN) and run preflight + Tier 1 PR checks
cortex decide --uid ADR-0001 --title 'Database Deletion Policy' \
  --body 'Physical DELETE on nodes and edges is forbidden; use DEPRECATED lifecycle transitions.' \
  --reversibility one_way_door --sensitivity shareable
cortex doctor --json
cortex ci-check --tier 1 --base HEAD~1 --head HEAD --json
```

- **Full Installation, Greenfield/Brownfield Setup & Harness Details:** See [Product Introduction & Getting Started](docs/product-overview-and-getting-started.md) and [Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md) (covers **Google Antigravity** `agy`, **Claude Code**, **Cursor**, **OpenCode**, **Pi Coding Agent**, isolated `--target gemini-legacy`, `DOC-01..DOC-13`, and `agy` `/mcp` discovery).
- **Model-Only `toolchains.lock.json`, Triple-Target Neural Runtime & Ecosystem SCIP Delegation (`ADR-0012`):** `toolchains.lock.json` pins strictly SHA-256-verified `multilingual-e5-small` neural weights across all targets — macOS (`candle-core 0.11.1` Accelerate), Linux GNU (`ort 2.0.0-rc.15` / ONNX Runtime `1.31.0` QInt8), and Linux musl (`tract-onnx 0.22.6` QInt8) — with zero-download deterministic fallback ([Architecture & Internal Mechanics](docs/architecture-and-internals.md) · [Features & Full CLI Reference](docs/features-and-cli-guide.md)); SCIP language indexers are managed via native ecosystem tools inside hardened OS sandboxes ([Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md) · [ADR Registry](docs/README.md#sealed-architecture-decision-records)).

---

## 5. Documentation Map

- **[Documentation Index & SSOT Ownership Matrix](docs/README.md) · [Security Policy](SECURITY.md):** Complete reading order, topic ownership table, and vulnerability disclosure policy.
- **[Sealed Architecture Decision Records (`ADR-0001..ADR-0030`)](docs/README.md#sealed-architecture-decision-records):** The sole canonical registry of append-only, cryptographically stamped `HUMAN_VERIFIED` architectural decisions (`docs/adr/`).
- **[Product Introduction & Getting Started](docs/product-overview-and-getting-started.md):** 30-second pitch, tool comparison matrix, canonical installation, Greenfield & Brownfield onboarding, and FAQ.
- **[Features & Full CLI Reference](docs/features-and-cli-guide.md):** 3-tier `CommandInitPolicy`, all 44 CLI subcommands (incl. `serve --compute-threads`, `init --preset`, `calibrate --personal`, `adr revoke --superseded-by`, `grant reauth-session`, `rules pack`, `eval --suite` & `stats quality --since-current-build`), flags, `CORTEX_EMBEDDER`, canonical exit codes, 5 MCP tools & prompts, and `DIL-01..12` calibration.
- **[Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md):** 5-harness (+ `gemini-legacy`) hook/MCP layouts, `ADR-0016` 6-harness async `Stop` transcript sync, GitHub Actions `ci-check` & 7-job `rust-ci`, SCIP OS sandboxes, `orchestrate` (`ADR-0026` curated SRT allowlists), `cortex service`, `DOC-01..DOC-13` matrix, and Troubleshooting & Recovery runbook.
- **[Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md):** Enforcement vs. Personal Cognitive Planes (`ADR-0024` orthogonal `--template` × `--preset` & decoupled `calibrate --personal`), `policy.lock.json` `v1.3` (`15` `PolicyControls` & `parent_controls_floor`), `_genesis/maintainers.toml` RBAC/vetoes, multi-sig ADRs, `RulePackManifest` `v1.1` (`ADR-0025`), and all 6 annotated schemas.
- **[Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md):** Trust hierarchy, `/dev/tty` PIN/SSHSIG quorum, negation-safe `U-Gate v2` (`ADR-0015`/`0029`/`0030`) & 6/6-harness passive `Stop` sync (`ADR-0016`), and the 6-Layer `cortex eval --suite all` + opt-in blind LLM A/B benchmarks.
- **[Architecture & Internal Mechanics](docs/architecture-and-internals.md):** Dual-SQLite (`Migration v5`) + `events.sqlite` + `relay.sqlite` schemas, `RCU` (`CXSNAP35` + `IVF`), triple-target `multilingual-e5-small`, hybrid retrieval (water-filling distillation, cross-lingual vector standout gating, selective FTS conjunction, SCIP witness/warmup & clause dedup), grounded cognitive assemblers, `U-Gate v2` internals & async transcript worker, Layer 5 local telemetry, `Cortex Relay` E2EE, and `RepoPathPolicy`.
- **[Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md):** Threat model, `crates/cortex-sys` `#![forbid(unsafe_code)]`, 4-tier `Tier × Operation` path SSOT (`23` filenames / `6` exact paths, `ADR-0020`), layered peer ancestry & 4-state `GrantCallerIdentity` (`ADR-0027`), 6-harness boundaries, and `ADR-0014`/`0019`–`0022`/`0025`–`0027` execution, CLI governance, pack, SRT egress, and subagent RO / orphan reauth hardening.
- **[4-Layer Versioning & Release Engineering](docs/versioning-and-release-architecture.md) · [Changelog](CHANGELOG.md):** Two-Axis SSOT (`Cargo.toml` SemVer vs. `CORTEX_SCHEMA_VERSION`), internal-crate `publish = false`, `build.rs` provenance, and `mise` release & anti-drift tasks.
- **[Hands-On Antigravity (`agy`) Demo Lab](docs/antigravity-demo-reproduction-guide.md):** Reproducible 9-experiment microservice sandbox exercising MCP tools, hooks, scoped grants, `ci-check`, `critic`, `orchestrate`, and `upgrade`.
