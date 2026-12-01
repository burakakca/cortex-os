# CORTEX-OS Features and Full CLI Reference

- **Document Scope:** Root Flags, 3-Tier `CommandInitPolicy` (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`), Complete CLI Command Reference (including `ADR-0002` `grant`, `ADR-0008`/`ADR-0009` `approve --supersede`, `consolidate` Shadow Pruning/Staging, `eval --embedder` `offline_smoke` vs. `neural_semantic`, `service`, and P1/P2 Subcommands), Canonical Exit Codes, `+0 MB` Exocortex MCP Tools (6/6-Harness Primary `cortex_teach_rule`) & 5 Prompt Workflows, Exact `DIL-01..12` Calibration, Bounded `.cortex-pack` `3-Hop` Chess Critic, and Blind Dual-Agent AST Rule Synthesis
- **Product / Schema Version:** `v3.9.0` (`schema=3.5.0-FINAL`, `user_version = 5`, `ADR-0005`..`ADR-0009`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) | [Security Hardening](./security-hardening-and-trust-boundaries.md) | [Architecture](./architecture-and-internals.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Root Flags & 3-Tier Runtime Capability Policy (`CommandInitPolicy`, `ADR-0006` §2)

The `cortex` binary enforces an active **3-tier runtime capability guard** (`AtomicU8` policy state checked directly inside `SqlitePool::open` and `NeuralEmbedder::init`, failing closed on policy violations) so lightweight hooks (`< 15 ms`), audit/lint verifiers, and CI gates (`< 120 MB` RSS) never load embedding weights or open SQLite handles unnecessarily:

```bash
# Print binary version, build provenance, schema contract, and active quantization profile
cortex -V
cortex --version
# -> cortex 3.9.0 (build=3.9.0, schema=3.5.0-FINAL, profile=multilingual-e5-small-v1-f16)

# Verify the in-process ast-grep-core engine alongside version metadata (DOC-02)
cortex --version --ast-grep
# -> cortex 3.9.0 (build=3.9.0, schema=3.5.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)
```

| Policy Class | Mechanical Runtime Guarantee | Subcommands Covered |
| :--- | :--- | :--- |
| **`StatelessZeroDb`** | **0 SQLite opens AND 0 ML model weight loads**; guarantees `< 15 ms` hook latency and `< 120 MB` CI RSS. | `ci-check`, `synthesize-rule`, `doctor`, `calibrate`, `toolchain`, `spec to-adr`, `devcontainer init`, `service` (`install\|uninstall\|status\|start\|stop\|restart`), `adr stamp` (without `--db`), `adr veto`, `adr supersede --file` (without `--db`), `adr add\|lint\|audit`, `rules lint`, `rules pack verify`, all `--self-test` flags, `hook-agy pre-invocation\|pre-tool-use`, `hook-claude user-prompt-submit\|pre-tool-use`, `hook-cursor before-prompt\|before-shell\|pre-tool-use`, `hook-opencode pre-invocation\|pre-tool-use`, `hook-pi before-agent\|pre-tool-use`, `hook-gemini before-agent\|before-tool` |
| **`SqliteOnlyZeroModel`** | SQLite read/write allowed; **0 ML model weight loads** (zero tensor allocation). | `upgrade`, `grant` (`approve\|add\|review\|list\|revoke\|prune`), `audit verify\|export`, `stats tokens`, `tui --snapshot\|--json`, `adr site`, `mcp-stdio` (zero-RAM stdio bridge + offline `cortex_request_access`) |
| **`LazyStatefulAllowed`** | Full SQLite + lazy single-load (`OnceLock`) neural embedding worker (`2 MiB` stacks) initialized only when required. | `serve`, `recall`, `status`, `init`, `bootstrap`, `decide`, `approve`, `reject`, `adr stamp --db`, `adr supersede` (without `--file`, or with `--db`), `adr adopt\|revoke\|update`, `tui` (interactive), `ui`, `gc`, `relay serve`, `sync push\|pull\|shred`, `consolidate`, `export-rule`, `rules pack install`, `outbox`, `feedback`, `ingest-hook`, `eval`, `scip`, `critic`, `orchestrate`, `hook-agy stop`, `hook-claude stop`, `hook-cursor stop`, `hook-opencode stop`, `hook-pi stop`, `hook-gemini after-agent` |

---

## 2. Complete CLI Command & Flag Reference

### 2.1 Memory Daemon, Health & Hybrid Retrieval (`serve`, `recall`, `status`, `mcp-stdio`)

#### `cortex serve`
Starts the `0600` `UDS` memory, `U-Gate`, and `SCIP` broker daemon (supports `launchd` and `systemd --user` socket activation). Honors `CORTEX_EMBEDDER=auto|neural|deterministic` (invalid values exit `64`); `HELLO` accepts any known CORTEX model ID (`multilingual-e5-small-v1-*`, `pread-table-v1`, `deterministic-fnv1a-v1`), rejects unknown IDs with `MODEL_ID_MISMATCH`, and returns `HelloAck.active_model_id`.
- **Flags:** `--socket <PATH>`, `--launchd-socket <KEY>`, `--systemd-notify`, `--db <PATH>`, `--code-db <PATH>`, `--workers <N=2>`, `--verify-local-endpoint`
```bash
cortex serve --workers 2 --verify-local-endpoint
```

#### `cortex recall`
Queries hybrid `BM25 + e5-small + 2-Hop Graph + RRF (k=60)` memory over `0600` `UDS` with TR/EN-aware BPE token budgeting (`DEFAULT_HOOK_TOKEN_BUDGET = 1200` in hooks, `--token-budget <N=2048>` in CLI) and optional `--active-path` (`path_globs` `1.25x` RRF boost and out-of-scope filtering), returning a `<cortex_context_<nonce>>` XML envelope or `--json`.
- **Positional Argument:** `<QUERY>`
- **Flags:** `--workspace <DIR>`, `--namespace <NS>`, `--token-budget <N=2048>`, `--active-path <REL_PATH>` *(repeatable)*, `--socket <PATH>`, `--json`, `--verify-local-endpoint`
```bash
cortex recall "SQLite physical delete and HITL approval rules" \
  --active-path crates/cortex-core/src/db/nodes.rs \
  --token-budget 1200 \
  --json
```

#### `cortex status`
Reports authenticated `cortex serve` health, active `model_id`, `embedder_mode` (`CORTEX_EMBEDDER=auto|neural|deterministic`; invalid env exits `64`), `effective_model_id`, explicit `passive U-Gate disabled (non-neural)` visibility whenever a non-neural embedder is active (`ADR-0008`), `RCU` epoch, active grant summary, and workspace binding.
- **Flags:** `--workspace <DIR>`, `--socket <PATH>`, `--json`

#### `cortex mcp-stdio`
Zero-extra-RAM (`+0 MB`) `JSON-RPC 2.0` (`2024-11-05`) stdio MCP bridge forwarding tool calls to `cortex serve` and serving `prompts/list` & `prompts/get` (auto-detects newline-delimited and `Content-Length` framing, emits compact JSON responses and MCP `initialize` `instructions` + `"prompts": { "listChanged": false }`).
- **Flags:** `--socket <PATH>`, `--workspace <DIR>`, `--verify-local-endpoint`

---

### 2.2 Constitution, Policy Ratchet, Epistemic Decisions, Team ADRs & Specs

#### `cortex init`
Initializes a repository workspace; supports zero-friction OSS contributor setup (`--contributor` / `--oss-contributor`), governance constitution templates (`--template <strict|balanced|startup>`), hierarchical monotonic strictness ratchets (`--parent-policy <PATH>`), `BLAKE3`-sealed `policy.lock.json` (`schema_version: "1.2"`, sealing `_genesis/constitution.yaml`, recursive `.cortex/rules/**`, `_genesis/maintainers.toml`, `.cortex-pack/*.pack`, `parent_controls_floor`, and all `13` runtime `PolicyControls` including custom path-tier globs; preserves existing valid v1.2 custom path policies when re-sealing) generation (`--write-policy-lock`), and read-only validation of the personal `$CORTEX_HOME/profile.yaml` ZPD overlay (fallback `~/.cortex/profile.yaml`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).
- **Flags:** `--contributor`, `--oss-contributor`, `--template <strict|balanced|startup>`, `--parent-policy <PATH>`, `--write-policy-lock`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex init --contributor
cortex init --template balanced --parent-policy ../org-policy.yaml --write-policy-lock --json
```

#### `cortex policy` (`show`, `verify`, `reseal`, `protect`, `relax-default`, `ci-block-tier2a`, `sign`) (`ADR-0011`, `StatelessZeroDb`)
Human-only (`/dev/tty`; strictly excluded from `READ_ONLY_CORTEX_SUBCOMMANDS` and unconditionally blocked with `EXIT 78` in agent/subagent shells) policy lockfile manager for `policy.lock.json` `schema_version: "1.2"` custom repository path tiers (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`, and `parent_controls_floor`). When a solo repository has no `policy.lock.json` yet, mutating subcommands synthesize a solo-safe `PolicyControls::minimal_solo_baseline` (`allow_inline_suppressions: false`, `egress_mode: "cloud_llm"`, `quorum_one_way_door >= 1`) rather than silently activating `Strict`. Weakening operations (`protect remove`, `relax-default add`, `ci-block-tier2a off`) require a physical **`/dev/tty` 4-digit CSPRNG PIN** (plus Ed25519 SSHSIG `--signer`/`--sign-key` co-signing whenever `_genesis/maintainers.toml` is present).
- **Subcommands:**
  - `cortex policy show [--workspace <DIR>] [--json]`: Display the verified `policy.lock.json` (`v1.1`/`v1.2`) effective controls, custom path tiers, and `parent_controls_floor`.
  - `cortex policy verify [--workspace <DIR>] [--json]`: Verify `policy.lock.json` digests, anti-smuggling invariants, and `required_axiom_ids` (`EXIT 78` on tamper/drift).
  - `cortex policy reseal [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--json]`: Re-compute digests and re-seal `policy.lock.json` as `v1.2`, preserving `effective_controls`, `hierarchy`, and `parent_controls_floor`.
  - `cortex policy protect <add|remove> <--tier1|--tier2a> <GLOB> [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--json]`: Add or remove a repo-relative custom Tier-1 (`protected_paths_tier1`) or Tier-2A (`protected_paths_tier2a`) glob (`remove` requires `/dev/tty` PIN; cannot weaken below `parent_controls_floor`).
  - `cortex policy relax-default <add|remove> <GLOB> [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--json]`: Relax or restore a root-anchored non-`cortex-ci.yml` `.github/workflows/**` glob in `relaxed_default_tier2a_paths` (`add` requires `/dev/tty` PIN; never permits relaxing `.github/workflows/cortex-ci.yml` or Tier-1 invariants).
  - `cortex policy ci-block-tier2a <on|off> [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--json]`: Toggle whether `cortex ci-check` blocks PRs touching `protected_paths_tier2a` (`EXIT 78`) vs. emitting `CORTEX-CUSTOM-TIER2A-AUDIT` SARIF audit notes (`off` requires `/dev/tty` PIN; `cortex orchestrate` always quarantines custom Tier-2A edits regardless).
  - `cortex policy sign --signer <ID> --sign-key <PATH> [--base <REV>] [--workspace <DIR>] [--json]`: Append a deduplicated Ed25519 SSHSIG maintainer co-signature (`cortex-policy-ratchet-v1`) into `policy.lock.json.sigs` against `HEAD`/`--base` for team quorum ratification.
- **Mandatory `CORTEX_CI_IMAGE` Rollout Order:** Upgrade pinned `vars.CORTEX_CI_IMAGE` in GitHub Actions to `v3.10.0+` **BEFORE** committing a `schema_version: "1.2"` `policy.lock.json` (older `v3.9.x` CI images reject `v1.2` lockfiles fail-closed with `EXIT 78`).
```bash
cortex policy show --json
cortex policy protect add --tier1 'billing/**'
cortex policy protect add --tier2a 'migrations/**'
cortex policy relax-default add '.github/workflows/docs-preview.yml'
cortex policy ci-block-tier2a on
cortex policy verify --json
```

#### `cortex calibrate`
Answers the `12` senior engineering dilemmas (`DIL-01..DIL-12`, sourced from `cortex_core::exocortex::CALIBRATION_DILEMMAS`) interactively or deterministically to write either a personal workstation ZPD overlay (`$CORTEX_HOME/profile.yaml`, fallback `~/.cortex/profile.yaml`, `0600`) or the repository constitution (`<workspace>/_genesis/constitution.yaml`, `< 50 KiB`, `O_NOFOLLOW`).
- **Personal vs. Project Team Guard (`ADR-0003`):**
  - `--personal`: Writes `$CORTEX_HOME/profile.yaml` (or `<--cortex-home>/profile.yaml`, fallback `~/.cortex/profile.yaml`, `0700` dir / `0600` file, `verify_no_symlink_chain` + `O_NOFOLLOW`) using the strict `PersonalProfile` schema (`version`, `identity`, `expertise_map.{mastery, active_growth}` **only** — structurally forbids `guardian_watch`, `axioms`, and `project_id`) without touching `_genesis/constitution.yaml`.
  - Default / `--project`: Targets `<workspace>/_genesis/constitution.yaml` and preserves existing `project_id`, `axioms`, and `guardian_watch` when updating. In team-governed repos where `_genesis/maintainers.toml` or `policy.lock.json` exists, overwrites are refused unless **both** `--project` and `--force` are passed (recommending `cortex calibrate --personal` for individual ZPD preferences).
- **Flags:** `--workspace <DIR>`, `--defaults`, `--answers <A,B,...>`, `--personal`, `--project`, `--force`, `--cortex-home <DIR>`
```bash
# Individual developer personal ZPD & language overlay (never touches repo constitution)
cortex calibrate --personal --answers 'A,A,A,A,A,A,A,A,A,A,A,A'

# Explicit team constitution update in a governed repo
cortex calibrate --project --force --answers 'A,A,A,A,A,A,A,A,A,A,A,A'
```

#### `cortex decide`
Records a `HUMAN_VERIFIED` architectural decision directly in `cortex.sqlite` after passing the mandatory physical **`/dev/tty` 4-digit CSPRNG human presence PIN** challenge (zero production test bypasses; blocked in automated `CORTEX_ORIGIN_TRACE_ID` subagent sessions). When `_genesis/maintainers.toml` is present, unsigned `/dev/tty` never satisfies quorum (even at quorum 1); pass `--signer` with `--sign-key` (or `--sig` / `--sig-file`) to sign the `cortex-hitl-decide-v1` payload (`ADR-0004`). Always pass `--uid ADR-XXXX` when sealing an ADR decision so SQLite UIDs match Markdown frontmatter.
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
Approves or rejects a queued HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`, `DEMOTE`, `MODIFY_CONSTITUTIONAL`) atomically (`BEGIN IMMEDIATE` via shared `db/promote_tx.rs`) after verifying the mandatory physical **`/dev/tty` 4-digit human presence PIN** and recording the attestation in `hitl_approvals` (and the `BLAKE3` `audit_ledger`). Supports Ed25519 SSHSIG reviewer authentication (`--sig` / `--sign-key`), raise-only M-of-N distinct human reviewer quorum (`--quorum <M>` can only raise, never lower, `_genesis/maintainers.toml` or `policy.lock.json` thresholds), and **`--supersede <UID>`** (`ADR-0009`: atomically deprecates an existing same-namespace `ACTIVE + HUMAN_VERIFIED` rule — `CONSTITUTIONAL` nodes remain strictly immune — inserts a `SUPERSEDES` edge, writes `pending_compaction_ops`, and updates live `RcuIndex` with a tombstone). When `_genesis/maintainers.toml` is present, unsigned `/dev/tty` never satisfies quorum (even quorum 1), and `cortex reject` signs a domain-separated `cortex-hitl-reject-v1` veto persisted in `hitl_approvals` (`maintainer_veto_sshsig` / `webauthn_veto`) (`ADR-0004`). Updates sync live into `cortex serve`'s `ArcSwap<ActiveSnapshot>` via `wal_seq` with zero restart.
- **`cortex approve <MUTATION_ID>` Flags:** `--reviewer <STR=local_human_cli>`, `--sig <ARMOR_OR_PATH>`, `--sign-key <PATH>`, `--quorum <M>`, `--note <STR>`, `--sensitivity <local_only|shareable|public>` (default: **`local_only`** — fail-closed), `--supersede <UID>` *(optional same-namespace `ACTIVE + HUMAN_VERIFIED` rule to supersede atomically per `ADR-0009`; overrides staged `supersedes_uid`)*, `--workspace <DIR>`, `--db <PATH>`, `--json`
- **`cortex reject <MUTATION_ID>` Flags:** `--reviewer <STR=local_human_cli>`, `--reason <STR>` *(required)*, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR>`, `--sig-file <PATH>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex approve mut_019a8c4e7f --reviewer 'burak' --sign-key ~/.ssh/id_ed25519 --quorum 2 --supersede RULE-OLD-01 --note 'Approved in architecture review' --sensitivity shareable --json
cortex reject mut_019a8c4e80 --reviewer 'alice-sec' --signer 'alice-sec' --sign-key ~/.ssh/id_ed25519 --reason 'Speculative one-off experiment' --json
```

#### `cortex adr` (`stamp`, `veto`, `supersede`, `adopt`, `revoke`, `add`, `lint`, `update`, `audit`, `site`)
Manages Markdown Architectural Decision Records (`docs/adr/*.md` and `_cortex/decisions/*.md`), external ADR registries (`_cortex/adr.lock`), and static ADR portals with `O_NOFOLLOW`, partial-staging (`git add -p` / `MM`) guards, `/dev/tty` PIN verification, `_genesis/maintainers.toml` domain-scoped RBAC/veto policies, and multi-signature Ed25519/SSHSIG (`cortex_sigs` YAML block sequence, backward-compatible with legacy scalar `cortex_sig`/`cortex_signer`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)):
- `cortex adr stamp --staged [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--db <PATH>]`: Computes canonical digests for staged ADRs (conditionally binding non-empty `path_globs`, `risk_tags`, and `supersedes`) and writes frontmatter hashes atomically. When content and bound metadata are unchanged, additional maintainers can co-sign via `--signer` + `--sign-key`, preserving existing valid signatures and upserting their entry in `cortex_sigs`; any content or bound-frontmatter edit clears stale signatures atomically.
- `cortex adr veto [<TARGET> | --staged] --signer <ID> --sign-key <PATH> [--reason <STR>] [--workspace <DIR>] [--json]`: Signs and records a domain-separated Git ADR veto (`cortex-adr-veto-v1`, non-replayable as `cortex-adr-v1` approve) on a staged or explicit ADR file (`ADR-0004`). Any single verified veto from an active, scope-eligible maintainer holding an applicable policy's `veto_roles` unconditionally blocks promotion/acceptance (deny-overrides-allow).
- `cortex adr supersede <OLD_UID> --by <NEW_UID> [--file <PATH>] [--signer <ID>] [--sign-key <PATH>] [--workspace <DIR>] [--db <PATH>] [--json]`: Records an ADR supersession (`--by <NEW_UID>` supersedes `<OLD_UID>`) idempotently in frontmatter `supersedes:` (`--file`) and/or SQLite `SUPERSEDES` edges, enforcing cross-domain RBAC conjunction across both `<OLD_UID>` and `<NEW_UID>` (and conditionally binding `supersedes` into `adr_frontmatter_bound_digest`).
- `cortex adr adopt <UID> [--sensitivity <local_only|shareable|public>] [--workspace <DIR>] [--db <PATH>] [--json]`: Promotes an external `PROVISIONAL` ADR (by UID or `.md` path) to `HUMAN_VERIFIED` after `/dev/tty` human presence check and `policy.lock.json` / `maintainers.toml` authority evaluation (default `--sensitivity`: **`local_only`**).
- `cortex adr revoke <UID> --reason <STR> [--workspace <DIR>] [--db <PATH>] [--json]`: Transitions an obsolete ADR to `DEPRECATED` (never physically deleted), surfacing it in query-relevant `<revoked_decisions>`.
- `cortex adr add <SOURCE> [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Imports an external ADR path or shallow Git URL strictly under `PROVISIONAL` quarantine (`<= 64 KiB`, strips untrusted external stamps/signatures, updates `_cortex/adr.lock`; blocked in `CORTEX_ORIGIN_TRACE_ID` subagent sessions).
- `cortex adr lint [<PATH=docs/adr>] [--json]`: Statically lints ADR Markdown files, clearly separating blocking **`[ERROR]`** findings (`EXIT 1`: `<= 64 KiB` cap, Trojan-Source Bidi/zero-width Unicode, prompt-injection directives, invalid UID format `^[A-Z][A-Z0-9_-]{1,63}$`, unapproved external `HUMAN_VERIFIED`/`CONSTITUTIONAL` claims) from non-blocking **`[WARN]`** hygiene findings (`EXIT 0`: `ADR_MISSING_RECOMMENDED_SECTION`, `ADR_MULTI_PHASE_BLOAT`, `ADR_STALE_PROVISIONAL_STATUS_PROSE`).
- `cortex adr update [--uid <UID>] [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Refreshes external ADRs tracked in `_cortex/adr.lock` under `PROVISIONAL` quarantine.
- `cortex adr audit [--dest-dir <DIR>] [--lockfile <PATH>] [--workspace <DIR>] [--json]`: Verifies locked ADRs against `_cortex/adr.lock` `BLAKE3` digests and lint checks (`EXIT 78` on tamper).
- `cortex adr site [--out <DIR=target/cortex-portal>] [--workspace <DIR>] [--db <PATH>] [--json]`: Builds a zero-server, zero-CDN static HTML/JSON ADR & constitution portal (`index.html` + `portal-data.json` with strict CSP, HTML/JSON XSS escaping, `O_NOFOLLOW` writes, `policy.lock.json` + multi-sig `cortex_sigs` verification, and fail-closed `local_only` exclusion).
```bash
cortex adr lint docs/adr
cortex adr veto docs/adr/ADR-0005-payments.md --signer 'alice-sec' --sign-key ~/.ssh/id_ed25519 --reason 'Missing tenant isolation proof'
cortex adr supersede ADR-0004 --by ADR-0005 --file docs/adr/ADR-0005-payments.md
```

#### `cortex spec to-adr` & `cortex devcontainer init`
- `cortex spec to-adr <SPEC_MD> [--uid <UID>] [--out-dir <DIR=docs/adr>] [--path-glob <GLOB>...] [--json]`: Parses EARS (Easy Approach to Requirements Syntax — `Ubiquitous`, `EventDriven`, `StateDriven`, `UnwantedBehavior`, `OptionalFeature`) clauses from a specification Markdown file (ignoring fenced code blocks) and emits a `PROVISIONAL` ADR checklist with optional `path_globs`.
- `cortex devcontainer init [--out-dir <DIR>] [--dry-run] [--json]`: Generates hardened non-root (`UID 1000`, `CORTEX_EGRESS_MODE=strictly_local`, read-only `.cortex` mount) `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile.scip` templates via `O_NOFOLLOW`.

#### `cortex export-rule`, `cortex rules` (`lint`, `pack verify|install`), `cortex outbox`, `cortex feedback`
- `cortex export-rule <UID> [--out <PATH>] [--workspace <DIR>] [--db <PATH>] [--json]`: Exports a verified decision or rule into a shareable `.cortex/rules/<slug>.yml` or `docs/adr/<uid>.md` artifact for team Git review.
- `cortex rules lint [--workspace <DIR>] [--rules-dir <DIR>] [--json]`: Recursively validates `.cortex/rules/**` (`.yml`/`.yaml`, `O_NOFOLLOW`, fail-closed on symlinks, depth `<= 8`, cap `<= 512`) for syntax, duplicate IDs, `ast-grep-core` pattern compilation, locked `policy.lock.json` `rule_severities` floors, and Tier 2 targets without mutating files.
- `cortex rules pack verify <PACK> [--workspace <DIR>] [--require-signature | --allow-unsigned] [--json]`: Stateless (`StatelessZeroDb`) verifier for a signed/acceptance-tested rule & ADR cartridge (`<= 512 KiB`, **requires verified active `_genesis/maintainers.toml` signature by default**; pass `--allow-unsigned` only to explicitly opt out, runs in-process `ast-grep-core` against all `must_catch` and `must_pass` fixtures, and lints bundled ADRs).
- `cortex rules pack install <PACK> [--workspace <DIR>] [--rules-dir <DIR>] [--adr-dir <DIR>] [--require-signature | --allow-unsigned] [--force] [--json]`: Verifies (active maintainer signature required by default; `--allow-unsigned` opt-in; `--force` permits overwriting existing `.cortex/rules/<id>.yml` after `/dev/tty` human PIN confirmation) and atomically installs rules into `.cortex/rules/`, normalizes bundled ADRs unconditionally to `PROVISIONAL` quarantine under `_cortex/decisions/`, and writes `_cortex/pack-receipt.json` (`EXIT 78` if invoked from a `CORTEX_ORIGIN_TRACE_ID` subagent session).
- `cortex outbox list [--status <PENDING|PROCESSING|COMPLETED|FAILED|all>] [--limit <N=50>] [--workspace <DIR>] [--db <PATH>] [--json]` & `cortex outbox resolve <OUTBOX_ID> [--status <COMPLETED|FAILED>] [--note <STR>] [--workspace <DIR>] [--db <PATH>] [--json]`: Inspects or resolves legacy `outbox_queue` items (in `v3.9.0` per `ADR-0009` §4, `pending_hitl_mutations` is the sole HITL SSOT and `outbox_queue` remains dormant with zero new dual-writes until `v4.0.0`; `outbox resolve` routes any legacy promotion through the shared atomic `db/promote_tx.rs` contract).
- `cortex feedback [<UID>] [--from-sarif <SARIF_PATH>] [--useful|--noisy] [--note <STR>] [--workspace <DIR>] [--db <PATH>] [--json]`: Records direct `--useful`/`--noisy` retrieval feedback or ingests dismissed/flagged `SARIF 2.1.0` findings into `PROVISIONAL` rule candidates.

#### `cortex ingest-hook`
Routes single utterances, `.jsonl` transcripts (strict `User`-only turns), or read-only `.md` files through the **language-agnostic U-Gate v2** pipeline (`ADR-0008` & `ADR-0009`: `0` static language files, universal Unicode NFC + `.to_lowercase()` prefilter, compile-time pure-Rust `DecisionHead`, default-deny `Embedder::is_neural_e5()`, Tier-2 `shadow_rule_candidates` corroboration, `transcript_watermarks` tracking; passive harvesting fails closed with `0` writes when genuine `multilingual-e5-small` is unavailable).
- **Flags:** `--text <STR>`, `--lang <ISO>` *(DEPRECATED in `v3.9.0` — prints a deprecation warning and acts as a SemVer-compatible no-op; scheduled for removal in `v4.0.0`)*, `--md <PATH>`, `--transcript <PATH>`, `--conversation-id <ID>`, `--workspace <DIR>`, `--db <PATH>`, `--socket <PATH>`, `--origin-trace-id <ID>`, `--json`

---

### 2.3 Multi-Harness Bootstrap & Lifecycle Hooks

#### `cortex bootstrap`
Materializes `O_NOFOLLOW`-verified native layouts, universal root `AGENTS.md` (`<= 2.4 KB`), and 3 progressive-disclosure `SKILL.md` bundles (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`), plus optional managed `.git/hooks/{pre-commit,pre-push}` scripts.
- **Flags:**
  - `--target <antigravity|claude|cursor|opencode|pi|all|gemini-legacy>` *(default: `antigravity`; `all` targets the 5 first-class harnesses `{Antigravity, Claude, Cursor, OpenCode, Pi}`; `gemini-legacy` is isolated for enterprise/Vertex Gemini CLI setups)*
  - `--pin-bin [PATH]` *(pins the active `cortex` binary automatically when passed bare, or an explicit `<PATH>`, in generated MCP/hook configs)*
  - `--oss-contributor` *(configures zero-friction POSIX contributor hook mode)*
  - `--profile <default|lean>` *(default enables proactive Socratic coaching; `lean` trims directive prompts)*
  - `--git-hooks` *(installs managed `0755` `.git/hooks/pre-commit` and `.git/hooks/pre-push` containing `# CORTEX-OS MANAGED HOOK`; refuses to clobber foreign custom hooks unless `--force-git-hooks` is passed)*
  - `--force-git-hooks` *(overwrites existing non-CORTEX `.git/hooks/pre-commit` and `pre-push` when combined with `--git-hooks`)*
  - `--workspace <DIR>`, `--db <PATH>`

#### Harness Hook Bridges (`hook-agy`, `hook-claude`, `hook-cursor`, `hook-opencode`, `hook-pi`, `hook-gemini`)
All hook bridges read JSON from `stdin` and return pure single-line JSON on `stdout` (`--self-test`, `--socket <PATH>`, `--db <PATH>`):

| Command | Event Arguments (`<EVENT>`) | Target Harness |
| :--- | :--- | :--- |
| `cortex hook-agy` | `pre-invocation` \| `pre-tool-use` \| `stop` | Google Antigravity (`agy` CLI / IDE / 2.0) |
| `cortex hook-claude` | `user-prompt-submit` \| `pre-tool-use` \| `stop` | Claude Code (`claude` — wired for `UserPromptSubmit`, `PreToolUse`, and `Stop`) |
| `cortex hook-cursor` | `before-prompt` \| `before-shell` \| `pre-tool-use` \| `stop` | Cursor (`cursor` — wired for `beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`, `stop`) |
| `cortex hook-opencode` | `pre-invocation` \| `pre-tool-use` \| `stop` | OpenCode (`opencode`) |
| `cortex hook-pi` | `before-agent` \| `pre-tool-use` \| `stop` | Pi Coding Agent (`pi`) |
| `cortex hook-gemini` | `before-agent` \| `before-tool` \| `after-agent` | Enterprise Gemini Legacy (`--target gemini-legacy`) |

> [!NOTE]
> **Honest Rule-Capture Coverage (`ADR-0008` & `ADR-0009`):** MCP **`cortex_teach_rule`** is the **primary rule-capture channel across all 6/6 harnesses** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) in any language. Passive `Stop`-hook transcript harvesting is a **secondary safety net on supported harnesses** and fails closed (`0` writes) whenever genuine `multilingual-e5-small` (`Embedder::is_neural_e5()`) is unavailable.

---

### 2.4 Code Graph, Semantic Critic & Rule Synthesis (`scip`, `critic`, `synthesize-rule`)

- **`cortex scip [index|ingest]`:** Runs language indexers inside secret-protected OS sandboxes (`macOS Seatbelt Mode A` or `Linux bwrap + OverlayFS`) and populates `cortex_code.sqlite` + `scip_symbols_fts`. Flags: `--workspace`, `--socket`, `--direct`, `--code-db`, `--cortex-home`, `--profile`, `--linux-sandbox-script`, `--cmd`, `--scip-file`, `--force`, `--ci-ephemeral`, `--offline`, `--json`.
- **`cortex critic`:** Activates up to `2` `.cortex-pack/*.pack` domain cartridges via `1-hop` SCIP neighbor tags and filters `3-Hop` Chess Critic candidates (`falsifiable_if` non-empty, `confidence >= 0.75`). Flags: `--files`, `--diff`, `--packs-dir`, `--candidates-json`, `--synthesize-rule`, `--workspace`, `--db`, `--code-db`, `--json`.
- **`cortex synthesize-rule`:** Executes Blind Dual-Agent in-process `ast-grep-core` synthesis (`generator_id != tester_id`, `>= 3` structurally distinct `must_catch` ASTs, `0` false positives on `must_pass` / `--clean-dir`). Flags: `[<BUNDLE_POS>]`, `--bundle`, `--rule-yaml`, `--description`, `--generator-id`, `--tester-id`, `--must-catch`, `--must-pass`, `--clean-dir`, `--out-dir`, `--no-stage`, `--workspace`, `--json`.

---

### 2.5 Stateless PR Gate, Meta-Harness, Toolchain & Diagnostics

- **`cortex ci-check`:** Two-tier stateless (`StatelessZeroDb`, `< 120 MB` RSS) PR gate using `git ls-tree -r -z` + a persistent `git cat-file --batch` blob reader (`Tier 1`, enforcing `base:policy.lock.json` `v1.1`/`v1.2` monotonic ratchet with 2-step `parent_controls_floor` defense, solo vs. team quorum rules, custom Tier-1 hard tamper, custom Tier-2A `CORTEX-CUSTOM-TIER2A-AUDIT` SARIF notes or hard `EXIT 78` when `ci_block_custom_tier2a: true`, and policy-aware non-`cortex-ci.yml` `.github/workflows/**` checks; **rollout order:** upgrade pinned `vars.CORTEX_CI_IMAGE` to `v3.10.0+` BEFORE committing a `v1.2` `policy.lock.json`) and `RISK-019-SCIP` `<= 5`-hop reachability + `SARIF 2.1.0` (`Tier 2`, supporting sharded SCIP call-graph merging via `--base-scip-shard` and `--head-scip-shard`). Flags: `--tier <1|2>`, `--base`, `--head`, `--head-tree`, `--policy-dir`, `--rename-map`, `--max-fanout-files <N=200>`, `--min-ast-nodes <N=15>`, `--min-normalized-tokens <N=25>`, `--base-scip`, `--base-scip-shard` *(repeatable)*, `--head-scip`, `--head-scip-shard` *(repeatable)*, `--no-ignore`, `--policy-approved`, `--suppression-approved`, `--sarif-out`, `--ci-ephemeral`, `--offline`, `--skip-worktree-ignored-probe`, `--workspace`, `--json`.
- **`cortex orchestrate`:** Runs subagent commands (`--runner <srt|container-use>`; `direct-test` is gated behind the test-only `unsafe-direct-test` feature) under `0400` `srt` (injecting verified `policy.lock.json` custom `protected_paths_tier1` & `protected_paths_tier2a` into SRT `denyWrite`) or `UID 1000` `container-use` isolation with temporary `GIT_INDEX_FILE` verification, fail-closed quarantine barrier (`barrier.rs` aborts `EXIT 78` if a subagent touches custom Tier-2A paths even when `ci_block_custom_tier2a == false`), optional detached `--worktree` execution, `--from-sarif` repair feedback seeding, `--resume <TRACE_ID>` `0600` checkpoint continuation, **default-on** strict child-environment allowlist secret redaction (`--redact-secrets` ON by default; `--allow-secret-env` to permit explicit keys; bounded UTF-8-safe output/feedback capture), and up to `--max-retries 2` repair cycles. Flags: `--runner`, `--cmd`, `--base`, `--worktree`, `--from-sarif`, `--resume <TRACE_ID>`, `--redact-secrets` *(default: true)*, `--allow-secret-env <KEY>` *(repeatable)*, `--base-scip`, `--head-scip`, `--max-retries <N=2>`, `--test-cmd`, `--workspace`, `--cortex-home`, `--srt-bin`, `--container-use-bin`, `--srt-settings`, `--origin-trace-id`, `--db`, `--candidate-utterance` *(repeatable)*, `--lang <ISO>` *(DEPRECATED in `v3.9.0` — deprecation-warning no-op for SemVer compatibility; removed in `v4.0.0`)*, `--json`.
- **`cortex toolchain install` (`StatelessZeroDb`, `ADR-0007`):** Verifies and installs `SHA-256`-pinned SCIP indexers (into `$CORTEX_HOME/toolchains/<tool>/<version>/`) and generic neural models (`<model_id>`, e.g., `multilingual-e5-small`, into `$CORTEX_HOME/models/<model_id>/`) across `darwin-{arm64,x86_64}`, `linux-gnu-{x86_64,arm64}` (arch-qualified `libonnxruntime.so:linux-gnu-{x86_64,arm64}` ORT `1.31.0` via safe single-member `.tgz` extraction or direct raw `.so`), and `linux-musl-{x86_64,arm64}`. Model installs default to the compile-time embedded `toolchains.lock.json` trust root when `--lockfile` is omitted (SCIP tools retain `./toolchains.lock.json`), write **only** per-model `0600` `<model_dir>/toolchains.lock.json` + `<model_dir>/sha256.manifest` (never mutating global `$CORTEX_HOME/toolchains.lock.json`), enforce `ensure_human_non_subagent_process` (`EXIT 78`), require a physical `/dev/tty` 4-digit PIN when a custom `--lockfile` overrides the embedded manifest for a model (`EXIT 78` in non-TTY), support air-gapped multi-file installs via `--from-dir <DIR>` (mutually exclusive with `--archive`) and `file://` (`O_NOFOLLOW`), and fail closed with `EXIT 74` on placeholder or mismatched digests (`EXIT 78` on symlink/tamper). Flags: `[<NAME>]`, `--all`, `--include-models` *(opt-in with `--all`)*, `--lockfile <PATH>`, `--platform <KEY>`, `--archive <PATH>`, `--from-dir <DIR>`, `--dest-root <DIR>`, `--json`.
- **`cortex grant <approve|add|review|list|revoke|prune>` (`ADR-0002`, `ADR-0010` & `ADR-0011`, `SqliteOnlyZeroModel`):** Human-only (`/dev/tty` PIN; blocked under `CORTEX_ORIGIN_TRACE_ID`) scoped access grant manager implementing the 4-Tier Deny-Overrides-Allow model (`TIER1_CORTEX_INVARIANT` -> never grantable, incl. `_genesis/**`, `.cortex/**`, harness plugins, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, the 6 exact CORTEX files `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`, plus repo-custom `protected_paths_tier1`; `TIER0_MANAGED_TEMPLATE` -> `cortex upgrade` only; `TIER2_GRANTABLE` -> root-anchored repo-specific `.github/workflows/**` excl. `cortex-ci.yml` unless relaxed via `relaxed_default_tier2a_paths`, repo-custom `protected_paths_tier2a`, non-secret external paths, single-file, `--recursive` folder, or bounded `GitLocalWrite` actions `add,commit,branch,stash` including flag-free `git switch -c <branch>` / `git switch --create <branch>` under `branch` while `git switch <existing>` and `git checkout -b` remain Tier-1; `TIER2_SENSITIVE_BREAK_GLASS` -> single-file ephemeral `--once`/`--ttl <= 30m` + `--ack-secret-risk` only; generic `profiles/`, `scripts/`, and `toolchains/` application files outside exact CORTEX filenames and custom policy globs are `NormalWorkspace`). Authenticated by `BLAKE3_keyed` MAC (`$CORTEX_HOME/grants/` + `events.sqlite` + `audit_ledger`), atomic `--once` claims, and `HEAD`-bound `Stop` receipts. Subcommand flags:
  - `approve <REQUEST_ID>`: `--once`, `--ttl <DUR>`, `--session [ID]`, `--permanent` *(alias `--standing`)*, `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--ack-secret-risk`, `--workspace <DIR>`, `--json`
  - `add`: `--path <PATH>` *(mutually exclusive with `--git-local`)*, `--mode <read|write>`, `--recursive`, `--git-local <ACTIONS>`, `--once`, `--ttl <DUR>`, `--session [ID]`, `--permanent` *(alias `--standing`)*, `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--ack-secret-risk`, `--reason <STR>`, `--workspace <DIR>`, `--json`
  - `review <GRANT_ID>`: `--review-days <1..=90>`, `--signer <ID>`, `--sign-key <PATH>`, `--sig <ARMOR_OR_PATH>`, `--workspace <DIR>`, `--json`
  - `list`: `--pending`, `--expired`, `--workspace <DIR>`, `--json`
  - `revoke [<GRANT_ID>]`: `--all`, `--workspace <DIR>`, `--json`
  - `prune`: `--workspace <DIR>`, `--json`
- **`cortex upgrade` (`SqliteOnlyZeroModel`):** Non-destructive workspace template & schema upgrade manager backed by `.cortex/managed.lock.json` (`O_NOFOLLOW`, out-of-tree `0700` backup snapshots + recovery journal under `$CORTEX_HOME/upgrades/<ws_stem>/` with read-only rollback fallback to legacy `.cortex/backups/`, embedded historical hashes through `v3.9.1`, 3-way merge with `.cortex-merge` sidecars on customized templates, key-level `_genesis/constitution.yaml` preservation, non-destructive `policy.lock.json` v1.0->v1.2 `AdditiveSchemaMigration` & v1.1/v1.2 monotonic re-sealing preserving `parent_controls_floor` verbatim with backup & byte-identical rollback, strict User Data boundary preservation, and optional **`--restart-service`** automating stop -> upgrade/rollback -> start for installed OS services under a single `/dev/tty` PIN — 0-side-effect `--dry-run` with read-only `HELLO` mismatch probe and unit-binary mismatch warning, fail-fast refusal on standalone foreground `cortex serve` before PIN, major-upgrade confirmation before stopping the daemon, and best-effort restart skipped on mid-apply failure; cannot be combined with `--adopt`). Flags: `--dry-run`, `--adopt`, `--rollback [BACKUP_ID]`, `--restart-service`, `--confirm-major <VER>`, `--skip-db`, `--workspace`, `--cortex-home`, `--db`, `--socket`, `--json`.
- **`cortex service <install|uninstall|status|start|stop|restart>` (`StatelessZeroDb`):** Installs, removes, inspects, starts, stops (sending graceful `IpcRequest::Shutdown` over UDS before OS stop fallback), or restarts persistent OS-native background daemon activation (macOS user-owned `launchd` LaunchAgent via `launchctl bootstrap|bootout|kickstart` or Linux `systemd --user` socket + service units via `systemctl --user`). Non-`--dry-run` mutating actions enforce human non-subagent + `/dev/tty` checks (`EXIT 78` in agent shells). Per-subcommand flags:
  - `install`: `--dry-run`, `--cortex-home <DIR>`, `--socket <PATH>`, `--bin <PATH>`, `--json`
  - `uninstall`: `--dry-run`, `--cortex-home <DIR>`, `--json` *(no `--socket`)*
  - `status`: `--cortex-home <DIR>`, `--socket <PATH>`, `--json` *(no `--dry-run`)*
  - `start` / `stop` / `restart`: `--dry-run`, `--cortex-home <DIR>`, `--socket <PATH>`, `--json`
- **`cortex doctor` (`StatelessZeroDb`):** Read-only preflight audit across `DOC-01..DOC-13` (including `PATH` checks, `DOC-05` `Node.js >= 18 LTS`, installed SCIP toolchains, zero-ML `CORTEX_EMBEDDER=auto|neural|deterministic` resolution with `heavy_inits == 0` surfacing `embedder_mode`, `effective_model_id`, and `passive U-Gate disabled (non-neural)` when non-neural — invalid `CORTEX_EMBEDDER` exits `64` — plus read-only `$CORTEX_HOME/models/<model_id>/` SHA-256/permission/unlisted-file verification, 5-harness layouts, `DOC-09` MCP config poisoning/pinning scan, `DOC-10` managed template drift & pending `PROVISIONAL` ADR reminder, `DOC-11` `PATH` shadowing detection, `DOC-12` Scoped Access Grants Audit, and `DOC-13` Policy Ratchet Lockfile `policy.lock.json` v1.1/v1.2, custom path-tier counts & Required Axioms integrity with `cortex policy verify`/`reseal` remediation). Flags: `--workspace`, `--cortex-home`, `--socket`, `--json`.
- **`cortex eval` (`LazyStatefulAllowed`):** Runs quantitative benchmarks with explicit **`gate_profile`** transparency (`"offline_smoke"` vs. `"neural_semantic"`):
  - **`offline_smoke`** (`--embedder deterministic`, `CORTEX_EMBEDDER=deterministic`, weightless `auto`, or `pread-table-v1`): zero-download structural/prefilter/units/exact-dedup/fail-closed `!is_neural_e5()` + `AC-06.1` subagent quarantine + `0.00` Deprecated/Provisional/Egress/BOLA leakage + ASCII/token-overlap smoke recall (`>= 0.50`) so `cargo test --workspace` and OSS fork CI stay 100% green offline.
  - **`neural_semantic`** (`--embedder neural` / `CORTEX_EMBEDDER=neural` with SHA-256-verified `multilingual-e5-small`): evaluates the 6-language disjoint **`eval/ugate_v2_multilingual_benchmark.json`** `blind_holdout` (`<= 2.0%` passive FP, `>= 95.0%` 6-language conflict recall, `100%` cross-session corroboration with `AC-06.1` subagent block, `< 0.1 ms` `DecisionHead`, `< 80 ms` neural p95) alongside locked **`eval/sprint2_recall_corpus.json`** (`MRR@5 >= 0.80`, `Recall@5 >= 0.80`, `0.00` leakage) and locked **`eval/sprint5_pr_benchmark.json`** (`120`-PR pilot `FPR <= 5.0%`, `100%` suppression & tamper capture), reporting active `model_id`, `embedder_kind`, `gate_profile`, and latency p50/p95.
  - Flags: `--ugate-corpus <PATH>`, `--recall-corpus <PATH>`, `--pr-corpus <PATH>`, `--embedder <auto|neural|deterministic>` *(optional; overrides `CORTEX_EMBEDDER` env var, defaulting to `auto`; invalid `CORTEX_EMBEDDER` exits `64`; `neural` fails closed if SHA-256-verified weights are absent, mapping checksum mismatches to `EXIT 74` and symlink/tamper violations to `EXIT 78`)*, `--json`.

---

### 2.6 Self-Hosted Relay, E2EE Team Sync, Audit Ledger, Memory Consolidation & Admin UI (`P1` / `P2`)

> [!NOTE]
> **Local-First & Open-Core Architectural Principle:** Multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting are permanently excluded from CORTEX-OS. `cortex relay serve`, `cortex ui`, and `cortex adr site` operate strictly as self-hosted or local-loopback components under your team's full control.

#### `cortex relay serve` & `cortex sync` (`push`, `pull`, `shred`)
- `cortex relay serve [--host <HOST=127.0.0.1>] [--port <PORT=7744>] [--db <PATH>] [--allow-non-loopback] [--token-file <PATH>] [--token <project_id=secret>...] [--json]`: Starts the self-hosted HTTP/1.1 append-only `Cortex Relay` server backed by `relay.sqlite` (`WAL` + `TransactionBehavior::Immediate`, `1 MiB` request body cap, strict HTTP/1.1 framing, idempotent `(project_id, event_id)` deduplication, strict `local_only` rejection). Refuses non-loopback bind addresses unless both `--allow-non-loopback` and at least one non-empty project token are configured. Prefer `--token-file <PATH>` (`0600` non-symlink file owned by current `EUID`, `<= 64 KiB`) or `CORTEX_RELAY_TOKENS` env var over deprecated `--token` argv; authenticates project tokens in constant time.
- `cortex sync push --relay <URL> --project-id <ID> [--token <TOK>] [--workspace <DIR>] [--db <PATH>] [--keyring <PATH>] [--key-id <KID>] [--uid <UID>] [--signer <ID>] [--sign-key <PATH>] [--veto] [--json]`: Exports `shareable`/`public` nodes (`local_only` strictly forbidden; non-loopback relays require `https://` — `RELAY_CLEARTEXT_FORBIDDEN`; enforces `policy.lock.json` `egress_mode = "strictly_local"` fail-closed with `EXIT 78`; subagents with `CORTEX_ORIGIN_TRACE_ID` blocked with `EXIT 78`) as signed logical events (optional `--signer` + `--sign-key`, or `--veto` for a domain-separated `cortex-adr-veto-v1` veto signature per `ADR-0004`) or `BLAKE3` XOF + Encrypt-then-MAC E2EE envelopes (using a `0600` `O_NOFOLLOW` DEK keyring at `~/.cortex/dek_keyring.json` when `--key-id` is set) and pushes them to the relay.
- `cortex sync pull --relay <URL> --project-id <ID> [--token <TOK>] [--workspace <DIR>] [--db <PATH>] [--keyring <PATH>] [--since <SEQ=0>] [--limit <N=100>] [--json]`: Pulls cursor events (`1..=500`, mandatory `https://` on non-loopback hosts), rejects any `local_only` payload, unconditionally rejects remote mutations targeting local `CONSTITUTIONAL` / `NodeType::Axiom` nodes (`ConstitutionalMutationForbidden`), decrypts E2EE envelopes via the local DEK keyring, verifies M-of-N maintainer signatures and RBAC/veto policies against `_genesis/maintainers.toml` and `policy.lock.json`, branches concurrent divergent edits into `<uid>::conflict::<8hex>` + `pending_hitl_mutations` (never silent LWW), and re-embeds text locally.
- `cortex sync shred --relay <URL> --project-id <ID> --key-id <KID> --uid <UID> [--token <TOK>] [--workspace <DIR>] [--keyring <PATH>] [--signer <ID>] [--sign-key <PATH>] [--veto] [--json]`: Verifies `policy.lock.json` `egress_mode`, publishes a signed/quorumed `RedactedTombstone` (supporting `--signer`, `--sign-key`, and `--veto`) to `/v1/projects/<id>/shred`, and irreversibly deletes `--key-id` from the local `0600` DEK keyring (`crypto-shredding`) strictly *after* confirmed remote `200 OK` ACK so pulling peers verify authority and deprecate `<UID>` cleanly.

#### `cortex audit` (`verify`, `export`) & `cortex consolidate`
- `cortex audit verify [--events-db <PATH>] [--json]`: Zero-model (`SqliteOnlyZeroModel`) verifier checking the contiguous `seq = 1..N` `BLAKE3` hash chain (`GENESIS_AUDIT_HASH = "0".repeat(64)`) of the `audit_ledger` table inside `events.sqlite` (`EXIT 78` on sequence gap, chain link mismatch, or entry hash tamper).
- `cortex audit export --out <PATH> [--events-db <PATH>] [--limit <N>] [--json]`: Verifies the full `audit_ledger` hash chain first and exports verified entries as SIEM-ready `0600` JSONL via `O_NOFOLLOW` (refusing export with `EXIT 78` if any chain link is broken or output path is symlinked).
- `cortex consolidate [--workspace <DIR>] [--db <PATH>] [--threshold <F64=0.85>] [--stage] [--json]`: Always prunes expired namespace-scoped Tier-2 `shadow_rule_candidates` (`> 14`-day TTL, reporting `shadow_pruned` and `shadow_active` per `ADR-0009` §2), and defaults to read-only dry-run for `nodes`/`pending_hitl_mutations` while detecting active semantic duplicate pairs (`cosine >= threshold`), expired `review_horizon_days`, stale `PROVISIONAL` nodes (`> 30` days), and unpromoted shadow candidates. Passing `--stage` queues `PENDING` review items directly into `pending_hitl_mutations` (including staging eligible unpromoted shadow candidates as `PROVISIONAL` + `local_only` with zero `outbox_queue` writes and without the legacy 500-row pending dedup cap) without auto-promoting or auto-mutating `HUMAN_VERIFIED` nodes (blocked with `EXIT 78` in `CORTEX_ORIGIN_TRACE_ID` subagent sessions).

#### `cortex tui`, `cortex ui`, `cortex stats tokens` & `cortex gc`
- `cortex tui [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--days <N=30>] [--snapshot] [--json]`: 4-tab terminal governance dashboard (`HITL Queue`, `Memory & ADRs`, `Rules & Health`, `FinOps & Events`) surfacing `supersedes_uid` and `related_candidates_json` conflict context on pending HITL cards, with ANSI CSI/OSC/DCS/APC/PM/SOS & Unicode Bidi/control sanitization (`sanitize.rs`) and mandatory `/dev/tty` 4-digit PIN approval/rejection (sharing atomic `SUPERSEDES` promotion via `db/promote_tx.rs`) in interactive mode, or zero-model (`SqliteOnlyZeroModel`) ANSI-free output via `--snapshot` / `--json`.
- `cortex ui [--host <HOST=127.0.0.1>] [--port <PORT=7733>] [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--webauthn-store <PATH>]`: Loopback-only embedded web admin console (rejects non-loopback bind hosts, caps concurrent connections at `64` and requests at `64 KiB` / `5s`, rejects duplicate headers, authenticates **all** `GET` and `POST /api/*` routes with a memory-only `X-Cortex-CSRF`/Bearer token, enforces DNS-rebinding `Host`/`Origin` and strict CSP/CORP/Referrer-Policy headers, excludes `local_only` nodes from read views and fail-closed redacts `related_candidates_json` on non-`strictly_local` sessions per `ADR-0009` §3, and requires bound WebAuthn Level 2 P-256 hardware user verification or `/dev/tty` 4-digit PIN for HITL mutations including atomic `SUPERSEDES`).
- `cortex stats tokens [--workspace <DIR>] [--db <PATH>] [--events-db <PATH>] [--days <N=30>] [--json]`: Zero-model (`SqliteOnlyZeroModel`) read-only FinOps token usage, `budget_utilization_pct`, `(session_id, uid, wal_seq)` deduplication savings, and estimated USD savings report from `events.sqlite` (`cortex-admin` also exposes `node_revisions` / `edge_revisions` read-only audit history).
- `cortex gc [--db <PATH>] [--events-db <PATH>] [--days <N=90>] [--json]`: Runs bounded `events.sqlite` retention cleanup (`DEFAULT_EVENTS_RETENTION_DAYS = 90`), SQLite `PRAGMA incremental_vacuum` (active on both `cortex.sqlite` and `events.sqlite`), and FTS5 index optimization while preserving `HUMAN_VERIFIED` / `CONSTITUTIONAL` cognitive nodes (`PHYSICAL_DELETE_FORBIDDEN`).

---

## 3. Canonical Exit Codes (`crates/cortex-cli/src/exit_codes.rs`)

| Exit Code | Symbolic Name (`CanonicalExitCode`) | Trigger Condition |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` (`Ok`) | All governance, verification, or orchestration steps succeeded. |
| `1` | `EXIT_CI_VIOLATION` (`CiViolation`) | `Tier 1` AST rule violation, `route-guard` regression, or `Tier 2` `RISK-019-SCIP` call-path violation detected. |
| `64` | `CORTEX_ERR_SHALLOW_REPO` / `CLI_USAGE_ERROR` | Shallow clone (missing `--base` commit objects), invalid CLI arguments, or malformed plugin schema. |
| `65` | `CORTEX_ERR_NO_PROJECT_MARKER` | Supported project marker (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`) missing. |
| `71` | `XNU_NESTED_SEATBELT` | Nested macOS `sandbox-exec` rejected (route `cortex scip` through `launchd` `cortex serve` Mode A). |
| `74` | `CORTEX_ERR_CHECKSUM_MISMATCH` | Downloaded or installed toolchain, neural model weight, tokenizer, or ORT dylib failed `toolchains.lock.json` / `sha256.manifest` `SHA-256` verification (`toolchain install`, `doctor` `DOC-05`, `eval --embedder neural`). |
| `76` | `CORTEX_ERR_IPC_PROTOCOL` | `0600` `UDS` protocol, `EUID` peer match, or `ws_cap.token` authentication failure. |
| `77` | `CORTEX_ERR_SANDBOX_UNAVAILABLE` | Required OS sandbox (`sandbox-exec`, `bwrap + OverlayFS`, `srt`, or `container-use`) missing or unusable. |
| `78` | `POLICY_TAMPER_DETECTED` | Unauthorized modification of protected governance, plugin, sandbox, or `.env*` paths, symlink/permission/unlisted-file model tamper (`DOC-05`/`artifacts.rs`), subagent `toolchain install` or non-TTY custom `--lockfile` model override (`ADR-0007`), or agent governance bypass attempt. |
| `79` | `SUPPRESSION_BYPASS_REQUIRES_APPROVAL` | Newly added (`+` line) `// cortex-ignore` or `// ast-grep-ignore` without `--suppression-approved` (pure `.md`/`.markdown` files exempt). |
| `80` | `HITL_BYPASS_REVIEW` | Inline suppression added during `cortex orchestrate` subagent run; halted for human review. |
| `81` | `NEEDS_HUMAN_INTERVENTION` | `cortex orchestrate` exhausted `1 + max_retries` mechanical repair budget; circuit breaker tripped. |

---

## 4. Cognitive Exocortex MCP Tools & Workflow Prompts (`+0 MB` RAM)

`cortex mcp-stdio` exposes **5 MCP tools** and **5 MCP workflow prompts** (`prompts/list` & `prompts/get`), returning compact JSON payloads and advertising `"tools": { "listChanged": false }`, `"prompts": { "listChanged": false }`, and governance `instructions` in the MCP `initialize` response:

### 4.1 MCP Tools (`tools/list` & `tools/call`)

All 5 tools enforce **`additionalProperties: false` at runtime** inside `crates/cortex-cli/src/mcp_stdio/dispatch.rs` (rejecting any unknown argument key with `JSONRPC_INVALID_PARAMS`; `origin_trace_id` propagation belongs strictly in JSON-RPC `params._meta`, never undocumented tool `arguments`), and `MCP_SERVER_INSTRUCTIONS` covers all 5 tools (including `cortex_request_access`) plus the complete prohibited agent CLI list (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `init`, `bootstrap`, `upgrade`, `service`):

| MCP Tool | Parameters (`inputSchema` — required in **bold**) | Cognitive Role & Structured Response Guarantee |
| :--- | :--- | :--- |
| **`recall_context`** | **`query`** *(optional: `namespace`, `token_budget >= 64` [default `2048`], `active_paths` [array of workspace-relative paths, `maxItems: 32`])* | Queries hybrid `RRF` memory + `SCIP` symbols with `path_globs` scoping and `1.25x` RRF boosting on `active_paths`, returning active decisions, `<= 20%` query-relevant `<revoked_decisions>`, `<active_grants>`, and review-horizon reminders inside a `128-bit CSPRNG` XML envelope, plus **`active_grants_count`** in `structuredContent`. |
| **`cortex_steelman_challenge`** | **`decision_summary`**, **`reversibility`** *(explicitly required — `one_way_door` \| `two_way_door`; no silent fallback)* *(optional: `namespace`, `changed_files` [array of workspace-relative paths, `maxItems: 64`])* | Generates the strongest counter-thesis (`steelman`) and at least `3` blind spots using up to the top `5` relevant `_genesis/constitution.yaml` axioms, prior failures, `.cortex-pack` routing (`MAX_ACTIVE_PACKS = 2` with non-evictable `STRICT` Security slot), and bounded SCIP multi-hop neighbors (`<= 150 ms`). `SteelmanResponse` populates **`active_pack_ids`**, `dropped_pack_ids`, and **`pack_blind_spots`**. |
| **`cortex_teach_rule`** | **`title`**, **`body`** *(optional: `reversibility` [default `two_way_door`], `namespace`, `supersedes_uid` [active same-namespace `HUMAN_VERIFIED` rule UID to replace], `polarity_hint` [`affirmative` \| `negative` \| `revocation`])* | **Primary rule-capture channel across all 6/6 harnesses** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) in any language (`ADR-0009` §4). Stages natural-language rules in `cortex.sqlite` as `PROVISIONAL` + `local_only` with zero workspace file pollution (`draft_rule_path: null`), scans `RcuIndex` via `multilingual-e5-small` for top-3 similar active `HUMAN_VERIFIED` rules persisted in `pending_hitl_mutations.related_candidates_json` and returned as `related_candidates` (fail-closed redacting `local_only` titles when `effective_egress_mode != "strictly_local"`), opens a `PROMOTE_TEACH_RULE` HITL mutation ready for atomic `SUPERSEDES` via `cortex approve [--supersede <UID>]`, and is **blocked (`-32001`)** in subagent sessions (`CORTEX_ORIGIN_TRACE_ID` set). |
| **`cortex_socratic_explain`** | **`concept`** *(optional: `scip_symbol_opt`, `namespace`)* | **Enabled proactively by default** (disable directive prompting with `cortex bootstrap --profile lean`). Overlays personal `$CORTEX_HOME/profile.yaml` read-only per request in `cortex serve` and bridges `active_growth` areas to the developer's `mastery` domains and `SCIP` symbols via Socratic guiding questions (respecting `identity.primary_language`; pure `mastery` topics emit a concise direct bridge with empty `guiding_questions`). |
| **`cortex_request_access`** | **`target`**, **`capability`** (`fs_read` \| `fs_write` \| `git_local_write`), **`reason`** (`maxLength: 200`) *(optional: `recursive` [default `false`, Tier-2A directories only — forbidden for Tier-2B], `suggested_duration`: `once` \| `15m` \| `1h` \| `session` [default `once`; agents may NEVER request `permanent`])* | Stages a `PROVISIONAL` `ADR-0002` access request for a canonical Tier-2 path (single file only for Tier 2B) or comma-separated safe local git actions (`add,commit,branch,stash`) for `git_local_write`, returning the exact human `/dev/tty` `cortex grant approve <REQ_ID>` command. Rejects subagents, Tier-0 templates (`cortex upgrade`), and Tier-1 invariants immediately; never self-approves. |

### 4.2 MCP Workflow Prompts (`prompts/list` & `prompts/get`)

| Prompt Name | Arguments (`required` in bold) | Workflow Role |
| :--- | :--- | :--- |
| **`cortex-steelman`** | **`decision_summary`**, `reversibility` *(default: `one_way_door`)* | Runs a pre-decision `recall_context` + `cortex_steelman_challenge` sequence before irreversible architecture, schema, or trust-boundary changes. |
| **`cortex-teach-rule`** | **`rule_title`**, **`rule_body`** | Stages a persistent engineering rule in `PROVISIONAL` HITL quarantine via 6/6-harness primary MCP `cortex_teach_rule` (supporting optional `supersedes_uid`/`polarity_hint` and top-3 `related_candidates`) and outputs the `/dev/tty` `cortex approve <MUTATION_ID> [--supersede <UID>]` handoff. |
| **`cortex-adr-draft`** | **`topic`**, `uid` *(default: `ADR-XXXX`)* | Drafts a `PROVISIONAL` ADR under `docs/adr/` after querying `recall_context` and `cortex_steelman_challenge`, preparing human `cortex decide` and `cortex adr stamp --staged` commands. |
| **`cortex-socratic`** | **`concept`**, `scip_symbol` | Guides exploration of an `active_growth` engineering domain using Socratic inquiry anchored to verified `mastery` domains and `SCIP` symbols. |
| **`cortex-consolidate-review`** | `workspace` *(default: `.`)*, `similarity_threshold` *(default: `0.85`)* | Runs a `cortex consolidate --json` audit pruning expired Tier-2 `shadow_rule_candidates` and reporting `duplicate_pair`, `expired_review_horizon`, `stale_provisional`, and unpromoted shadow candidates for human HITL review. |

---

## 5. `_genesis/constitution.yaml` vs. `$CORTEX_HOME/profile.yaml` (`DIL-01..DIL-12` Calibration Matrix)

`cortex calibrate` consumes the single-source-of-truth `12`-dilemma table in `crates/cortex-core/src/exocortex.rs::CALIBRATION_DILEMMAS` (`cortex_core::exocortex::calibrate_constitution_from_answers`). Per `ADR-0003`, normative project axioms and `guardian_watch` live in repository `_genesis/constitution.yaml` (`cortex calibrate --project --force` in team repos), while personal language and ZPD (`identity`, `mastery`, `active_growth` only — never `guardian_watch`/`axioms`/`project_id`) live locally in `$CORTEX_HOME/profile.yaml` (fallback `~/.cortex/profile.yaml`, created via `cortex calibrate --personal`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).

Every dilemma `DIL-01..DIL-12` applies an independent, observable effect in `calibrate_constitution_from_answers`:

| ID | Category | Prompt Focus | Option A *(Default)* | Option B | Calibrated Effect |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`DIL-01`** | **Distributed Side Effects & SQL Safety** | Shipping payment or auth mutations under tight deadlines | Enforce idempotency keys, explicit timeouts, fault isolation, and strictly bound SQL parameters. | Allow optimistic retries and dynamic query builders when behind internal VPCs. | Sets `AX-001` baseline strictness weight (`0.98`/`0.93` vs. `0.85`/`0.80` combined with `DIL-10`). |
| **`DIL-02`** | **Protocol Openness & Tenant Isolation** | Integrating external auth, telemetry, and agent protocols in user applications | Mandate open standards (MCP, OIDC, OpenTelemetry) and derive `tenant_id` strictly from verified session claims. *(Note: governs user applications built with CORTEX-OS; the CORTEX-OS binary and `Cortex Relay` themselves remain strictly local-first and zero-OIDC/IdP.)* | Accept vendor-specific SDKs and client-supplied tenant headers behind API gateways. | Sets `AX-002` baseline weight (`0.92`/`0.88` vs. `0.82`/`0.78` combined with `DIL-11`). |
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

1. **`.cortex-pack` Domain Cartridges (`MAX_ACTIVE_PACKS = 2` with Non-Evictable `STRICT` Security Slot):** Matches `<workspace>/.cortex-pack/*.pack` by file paths (capped at `MAX_FILE_GLOB_SCORE_PER_PACK = 80` and `MAX_FILE_TAG_SCORE_PER_PACK = 36` so large PRs cannot score-flood out security cartridges), language tags, `guardian_watch` domains, and workspace-scoped bounded SCIP BFS neighbors (`MAX_CRITIC_SCIP_BFS_HOPS = 3`, `MAX_CRITIC_SCIP_BFS_NODES = 64`, `DEFAULT_STEELMAN_SCIP_DEADLINE = 150 ms`, `CALLS`-only by default with `edge_kinds` opt-in), verifying `BLAKE3` digests. Reserves Slot 1 inside the strict `<= 2` ceiling for the highest-ranked `STRICT` Security/Compliance pack and reports overflow explicitly via `dropped_packs` / `dropped_pack_ids`.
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
