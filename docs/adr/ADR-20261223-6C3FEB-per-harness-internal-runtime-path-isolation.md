---
uid: ADR-20261223-6C3FEB
title: "6x6 per-harness internal $HOME runtime path isolation with O_NOFOLLOW, EUID, and secret carve-outs"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/harnesses/harness_runtime_paths.rs
  - crates/cortex-cli/src/harnesses/agy_transcript.rs
risk_tags:
  - security
  - governance
  - harnesses
  - one_way_door
assumptions:
  - "All six supported coding harnesses (`Antigravity`, `Claude`, `Cursor`, `GeminiLegacy`, `OpenCode`, `Pi`) continue storing ephemeral runtime artifacts, spillover tool outputs, lazy MCP schemas, and user skills under deterministic `$HOME` subdirectories."
  - "`guard_core.rs` continues threading explicit `Option<HarnessId>` into `is_authorized_harness_runtime_target` strictly for non-shell file/directory tools before Tier-1/Tier-2 path evaluation."
revisit_if:
  - "A supported harness relocates its runtime artifact, spillover, or skill directory layout outside the allowlisted `$HOME` prefixes."
  - "A seventh coding harness is added to `HarnessId` requiring a new isolated row/column in the cross-harness verification matrix."
cortex_stamp: 9f0b6d63ba61f536086a94b6c27d2e7716cd83d124f81afa0b1d13523fc10320
stamped_blake3: 9f0b6d63ba61f536086a94b6c27d2e7716cd83d124f81afa0b1d13523fc10320
stamped_at: 2026-12-23T20:22:37.860845000Z
cortex_bound_blake3: 2dbe26c419862e111099ded10c6d9fd5486863e982abe4a0c5e211facba0d0a3
---

# ADR-20261223-6C3FEB: 6x6 Per-Harness Internal `$HOME` Runtime Path Isolation With `O_NOFOLLOW`, EUID & Secret Carve-Outs

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR (`0` Rust edits, `0` SQLite schema migrations, `0` `policy.lock.json` changes, `0` managed template changes): extracts and updates the 6x6 per-harness internal `$HOME` runtime path authorization contract from superseded umbrella `ADR-0005` into a dedicated 2-file ADR anchored strictly to `crates/cortex-cli/src/harnesses/harness_runtime_paths.rs` and `crates/cortex-cli/src/harnesses/agy_transcript.rs`, aligned with `ADR-0010` (removal of blanket `profiles/**` locks), `ADR-0014` (Antigravity `tasks/*.log` and workflow scratch scripts), `ADR-0016` (transcript layout), and `ADR-0020` (4-tier Read/Write model and Tier-1B auth/config isolation). Companion ADRs `ADR-20261223-80D037` (storage & epistemic authority, superseding `ADR-0005`) and `ADR-20261223-169E42` (Tier-A PID-1 trusted session roots) govern the other retired axes.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-6C3FEB`, `rust-governance-kernel` active, anchored to `AX-001`, `AX-002`, `ADR-0014`, `ADR-0005`, and incoming SCIP callers in `guard_core.rs` and `commands/memory.rs`); every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Each supported coding harness maintains ephemeral `$HOME` runtime directories (conversation artifacts, truncated tool-output spillover files, lazy MCP schemas, Plan Mode files, and user skills) adjacent to high-value Tier-1B harness settings, hooks, and OAuth credentials. Allowing every harness blanket access to all runtime paths leaks cross-harness artifacts (for example, `Claude` reading `Antigravity` conversation artifacts or `Cursor` tool spillover), whereas blocking a harness from reading its own runtime spillover or artifacts breaks basic operation — especially under `ADR-0020`'s `readonly_allowed` and `strict_grant_required` postures.

Because `ADR-0005` bundled this 6x6 isolation boundary alongside unrelated SQLite Migration v4 and OS peer-ancestry rules under `harnesses/**` while predating Antigravity's multi-surface layout (`antigravity`, `antigravity-cli`, `antigravity-ide`, `antigravity-acp`) and `tasks/*.log` / `scratch/**` allowances (`ADR-0014`), extracting the authoritative live contract into a 2-file ADR eliminates wildcard recall noise while keeping 6x6 cross-harness isolation explicitly governed.

## Decision

### 1. Strict Owning-`HarnessId`-Only Authorization & Non-Shell Confinement (`harness_runtime_paths.rs`)

- **Zero Cross-Harness Leakage (6x6 Isolation Invariant):** `is_authorized_harness_runtime_target` (and Antigravity facade `is_verified_antigravity_artifact_target` in `agy_transcript.rs`) MUST require an explicit `Some(HarnessId)` and authorize ONLY the owning harness's exact runtime layout. Harness-less evaluation (`None`) and every cross-harness combination (e.g., `Claude` targeting Antigravity `brain/`, `GeminiLegacy` targeting `~/.gemini/antigravity/**`, or `Cursor` targeting `~/.claude/plans/`) MUST return `false`, falling through to `ADR-0020` path-tier evaluation (unconditional Tier-1B `EXIT 78` denial on `~/.claude/**`, `~/.cursor/**`, `~/.config/opencode/**`, `~/.pi/**`, and Tier-1B `.gemini` auth/config/logs roots; `external_host_policy`-governed Tier-3 evaluation on non-secret `.gemini` runtime paths).
- **Zero Shell-Command or Workspace-Directory Exemptions:** Runtime path authorization applies strictly to structured non-shell file/directory tools (`!has_shell_cmd` in `guard_core.rs`) targeting absolute or `~/` paths resolved beneath `$HOME`. Shell commands (`run_command`, `Bash`, `run_shell_command`) and workspace-relative harness directories (`.claude/**`, `.cursor/**`, `.gemini/**`, `.opencode/**`, `.pi/**`, `.agents/**`) are NEVER exempted.
- **Fail-Closed Path Normalization, `O_NOFOLLOW` & Secret Carve-Outs:**
  - `parse_home_relative_target` strips `file://` URI prefixes (`strip_file_uri_prefix`) and rejects empty strings, lengths `> 1024` bytes, control characters (`char::is_control`), percent-encoded traversal/NUL smuggling (`%2e`, `%2f`, `%5c`, `%00`), confusable path homoglyphs, other-user tilde paths (`~other/...`), Windows drive prefixes, `.` / `..` components, wildcard/brace characters, depth `> MAX_RUNTIME_SEG_DEPTH` (`64`), and symlinked or foreign-UID `$HOME`.
  - `verify_home_chain_nofollow_euid` walks every segment component-by-component via `symlink_metadata` (rejecting any symlink or UID mismatch), opens the verified anchor directory with `O_NOFOLLOW | O_NONBLOCK` confirming directory type and EUID ownership, and verifies kernel canonical containment beneath the required prefix root.
  - `contains_forbidden_runtime_secret_or_config` enforces unconditional deny-overrides-allow across `is_secret_segments`, sensitive directories (`.git`, `.cortex`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`), `.env` / non-template `.env.*`, `oauth*`, `.credentials*`, and `FORBIDDEN_RUNTIME_FILENAMES` (`settings.json`, `settings.local.json`, `hooks.json`, `mcp.json`, `mcp_config.json`, `cli-config.json`, `argv.json`, `opencode.json`, `opencode.jsonc`, `oauth_creds.json`, `google_accounts.json`, `.credentials.json`, `credentials.json`, `auth.json`, `claude.md`, `gemini.md`, `agents.md`, `ws_cap.token`, `snapshot.key`, `grants.key`, `dek_keyring.json`, `webauthn_creds.json`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`).

### 2. Authoritative Six-Harness `$HOME` Runtime Matrix

| Harness (`HarnessId`) | Authorized Internal Runtime Scope *(Owning Harness ONLY)* | Unconditionally Denied *(All Harnesses)* |
| :--- | :--- | :--- |
| **`Antigravity`** *(surfaces in `ALLOWED_ANTIGRAVITY_SURFACES`: `antigravity`, `antigravity-cli`, `antigravity-ide`, `antigravity-acp`)* | **Conversation-bound `brain/<convId>`** (`is_valid_conversation_slug` `8..=64` chars, matching payload `conversationId`/`conversation_id`, plus strict `O_NOFOLLOW`/EUID verification whenever `artifactDirectoryPath` is supplied): **Read+Write** non-secret artifacts (including fresh-conversation first-artifact writes when `brain/` exists with `min_existing = 3`, excluding `.system_generated/**` by default) and `.system_generated/swarm/plan.json`; **Read-Only** directory listings on `brain/<convId>`, `mcp`, and `mcp/<server>`; **Read-Only** file tools (`read_file`/`view_file`/`read`) on `.system_generated/steps/<digits>/output.txt` and `.system_generated/tasks/<safe-slug>.log`; **Read-Only** lazy MCP schemas under `mcp/<server>/<tool>.json` and `mcp/<server>/instructions.md`. Also authorizes `is_verified_antigravity_scratch_script_path` (`brain/<convId>/scratch/**` non-dot/non-secret `run_workflow` scripts). | `$HOME/.gemini/{config/**,settings.json,oauth*}` *(excl. shared read-only skills below)*, `.system_generated/logs/**` agent reads/writes, cross-conversation `brain/<other-id>/**`, non-allowlisted `.system_generated/**` paths, workspace `.agents/**` & `.gemini/**`. |
| **`Claude`** | **Read-Only:** `$HOME/.claude/projects/<project>/tool-results/**` (non-dot, non-secret spillover). **Read+Write:** single-level `$HOME/.claude/plans/<plan>.md` (plus read-only directory listing on `$HOME/.claude/plans`). *(Read-only `$HOME/.claude/skills/<skill>/**` is authorized via shared `path_policy_skills.rs` below.)* | `$HOME/.claude/settings*.json`, `$HOME/.claude/hooks/**`, `$HOME/.claude/.credentials*`, `$HOME/.claude/CLAUDE.md`, workspace `.claude/**`. |
| **`Cursor`** | **Read-Only:** `$HOME/.cursor/skills/<slug>/**`, `$HOME/.cursor/projects/<project>/agent-tools/**`, and `$HOME/.cursor/projects/<project>/mcps/**/*.json` (non-dot, non-secret). | `$HOME/.cursor/hooks.json`, `$HOME/.cursor/mcp.json`, `$HOME/.cursor/cli-config.json`, workspace `.cursor/**`. |
| **`GeminiLegacy`** *(deprecated/frozen per `DEC-010F229EF33B`; documented as-is pending removal)* | **Read-Only:** `$HOME/.gemini/skills/<slug>/**` and `$HOME/.gemini/tmp/<id-slug>/**` (`8..=64`-char slug, non-dot, non-secret). | `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth_creds.json`, `$HOME/.gemini/GEMINI.md`, `$HOME/.gemini/antigravity*/**`, workspace `.gemini/**`. |
| **`OpenCode`** | **Read-Only:** `$HOME/.config/opencode/skills/<slug>/**` (non-secret). | `$HOME/.config/opencode/opencode.json*`, plugins, auth/credentials, workspace `.opencode/**`. |
| **`Pi`** | **Read-Only:** `$HOME/.pi/agent/skills/<slug>/**` (non-secret). | `$HOME/.pi/agent/extensions/**`, `settings.json`, auth/credentials, workspace `.pi/**`. |

- **Non-Code Prose/JSON Suppression Exemption (`is_suppression_exempt_runtime_artifact`):** Wraps `is_authorized_harness_runtime_target` across both `Antigravity` (`brain/<convId>/*.{md,markdown,json,txt,rst}`, `.system_generated/swarm/plan.json`) and `Claude` (`$HOME/.claude/plans/<plan>.md`) so prose references to inline suppression tokens inside verified non-code runtime artifacts never false-deny.
- **Shared Read-Only Installed Skill Roots (`path_policy_skills.rs`):** Installed read-only skill trees shared across agent ecosystems (`~/.claude/skills/<skill>/**`, `~/.gemini/config/skills/<skill>/**`, `~/.gemini/antigravity*/builtin/skills/<skill>/**`, `~/.agents/skills/<skill>/**`, `~/.codex/skills/<skill>/**`) are authorized harness-agnostically via canonical non-secret verification in `crates/cortex-cli/src/harnesses/path_policy_skills.rs` (`ALLOWED_SKILL_ROOTS` / `is_allowed_read_only_skill_path_ctx`), which is why `verify_claude_runtime_target` omits `skills/`.
- **Coherence With `ADR-0020` (Tier-1B vs. Tier-3 Split in `tiers_host.rs`):**
  1. **Tier-1B harness trees (`~/.claude/**`, `~/.cursor/**`, `~/.config/opencode/**`, `~/.pi/**`):** Classified as Tier-1B (`HomeTier1BDecision::Tier1BDeny`) in `crates/cortex-core/src/grants/tiers_host.rs`; `harness_runtime_paths.rs` is the sole owning-harness carve-out enforced fail-closed across **all** `external_host_policy` postures (including default `hands_off`), unconditionally blocking cross-harness access (`EXIT 78`).
  2. **Tier-3 `.gemini` runtime trees (`~/.gemini/antigravity*/brain/**`, `~/.gemini/antigravity*/mcp/**`, `~/.gemini/{skills,tmp}/**`, excluding Tier-1B `settings.json`, `oauth*`, `config/**`, `.system_generated/logs/**`, and writes to `.system_generated/{steps,tasks}/**`):** Classified as Tier-3 (`HomeTier1BDecision::NotTier1B`) under `ADR-0020`; `harness_runtime_paths.rs` enforces owning-harness isolation on writes under `readonly_allowed` and on reads+writes under `strict_grant_required`, while `is_suppression_exempt_runtime_artifact` and `is_verified_antigravity_scratch_script_path` apply across all postures.

## Alternatives Considered

1. **Rely Solely on `ADR-0020` Tier-3 Classification and Drop Per-Harness Isolation:** Rejected — breaks owning-harness runtime operability under `readonly_allowed` and `strict_grant_required` enterprise lockfiles, drops conversation-ID binding on Antigravity `brain/<convId>` artifacts and `scratch/**` workflow scripts, and removes `is_suppression_exempt_runtime_artifact` protection for Claude/Antigravity plan documents.
2. **Allow Shared Cross-Harness Access Across `$HOME/.gemini`, `$HOME/.claude`, and `$HOME/.cursor` Runtime Directories:** Rejected — violates least privilege by letting one compromised harness read another harness's conversation artifacts, plans, or tool spillover.
3. **Keep 6x6 Isolation Bundled Inside `ADR-0005` Under `harnesses/**`:** Rejected — forces every unrelated `harnesses/**` edit to recall stale Migration v4, `relay_sync`, and `tmux`/`screen` prose.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0014`, `ADR-0005`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus incoming SCIP callers in `guard_core.rs` and `commands/memory.rs`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Symlink, `O_NOFOLLOW | O_NONBLOCK`, `fstat`/UID fail-closed guarantees** | Preserves every `AX-001` check verbatim: `parse_home_relative_target` and `verify_home_chain_nofollow_euid` reject symlinked `$HOME`, symlinked ancestors, UID mismatches, traversal/percent/homoglyph smuggling, and unverified `artifactDirectoryPath` dangling symlinks via `lstat` + `O_NOFOLLOW | O_NONBLOCK` + kernel canonical prefix containment. Any I/O or validation error returns `false` (fail-closed). |
| **`[2: Secondary Axiom (AX-002)]` Anti-self-approval & protected-config immutability** | Drafted strictly `PROVISIONAL` awaiting human `/dev/tty` sealing (`0` code edits). `FORBIDDEN_RUNTIME_FILENAMES` and workspace-relative exclusions guarantee no harness runtime allowance can ever write hooks, settings, MCP configs, `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`, or `.cortex/**` / `_genesis/**`. |
| **`[3: Bi-Directional Premise Check (ADR-0014)]` Alignment with Antigravity `tasks/*.log`, `scratch/**` & secret-sweep defenses** | Fully upholds `ADR-0014`: retains read-only file-tool-only `.system_generated/tasks/<safe-slug>.log`, conversation-bound `is_verified_antigravity_scratch_script_path`, `.system_generated/logs/**` agent-tool denial, and zero weakening of `guard.search.secret-sweep` or `run_workflow` inspection. |
| **`[rust-governance-kernel #1–#5]` FS fail-closed, anti-self-approval, `cloud_llm` privacy, zero `unsafe`/modularity, N-1 compatibility** | Pure documentation/governance contract (`0` Rust changes): `#![forbid(unsafe_code)]`, `StatelessZeroDb` (`0` SQLite/model opens, `< 15 ms` hook SLA), `0` cloud egress changes, `0` schema/lockfile/template changes, and `0` LOC growth. |
| **`[SCIP 1-hop callers & Fanout]` `commands/memory.rs` (`sync_verified_transcript_local_db`) & `harnesses/guard_core.rs` (`collect_file_and_dir_phase1`, `evaluate_pre_tool_use_inner`)** | Zero Rust function signatures or semantics change (`is_authorized_harness_runtime_target`, `is_verified_antigravity_artifact_target`, `is_verified_antigravity_scratch_script_path`, `is_suppression_exempt_runtime_artifact`, `ALLOWED_ANTIGRAVITY_SURFACES`), keeping all 8 incoming callers across 4 external files 100% compatible. |

## Consequences

- **One-way-door commitments:** `$HOME` internal runtime path exemptions remain strictly isolated by explicit `HarnessId` across all six harnesses (zero cross-harness leakage, zero shell-command exemptions, zero workspace-relative exemptions), backed by `lstat` + `O_NOFOLLOW | O_NONBLOCK` + EUID + canonical containment and unconditional `FORBIDDEN_RUNTIME_FILENAMES` / secret deny-overrides-allow carve-outs.
- **Recall & governance impact:** Scoped strictly to `2` exact files (`harness_runtime_paths.rs` and `agy_transcript.rs`), eliminating `ADR-0005`'s `harnesses/**` wildcard noise while accurately reflecting Antigravity's four runtime surfaces (`antigravity`, `antigravity-cli`, `antigravity-ide`, `antigravity-acp`), `tasks/*.log`, and `scratch/**` workflow scripts.
- **Verification contract:** Existing 6x6 cross-harness isolation, symlink-escape, `artifactDirectoryPath` TOCTOU, `tasks/*.log`, `scratch/**`, and `FORBIDDEN_RUNTIME_FILENAMES` regression tests in `crates/cortex-cli/src/harnesses/tests/` continue enforcing every invariant as blocking CI checks.
