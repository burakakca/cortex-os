---
uid: ADR-0010
title: "Exact CORTEX path SSOT, zero-collision defaults, bypass hardening, and Stop-gate/template parity"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-01
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/grants/**"
  - crates/cortex-core/src/governance_paths.rs
  - crates/cortex-cli/src/harnesses/path_policy.rs
  - "crates/cortex-cli/src/harnesses/patch_shell_scan/**"
  - ".github/workflows/**"
risk_tags:
  - security
  - governance
  - one_way_door
cortex_stamp: d6512d5aebec243a510cdb42493cfdf2ae92ce0aa58686526a50cd7faa2f7e73
stamped_blake3: d6512d5aebec243a510cdb42493cfdf2ae92ce0aa58686526a50cd7faa2f7e73
stamped_at: 2026-12-01T08:58:00.377586000Z
cortex_bound_blake3: c0e3c8987833aa283d5b7bbb9b0dc55fd5284abec19ba6446ca7888d62b891db
---

# ADR-0010: Exact CORTEX Path SSOT, Zero-Collision Defaults, Bypass Hardening & Stop-Gate/Template Parity

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` path-SSOT and tamper-boundary contract for `v3.9.1` (`PATCH`, `0` SQLite migrations, `0` `policy.lock.json` schema changes): one `cortex-core` path SSOT, exact CORTEX-file locks replacing generic directory locks (`profiles/**`, `scripts/**`, `toolchains/**`), shell-`cwd`/glob/rename bypass hardening, unified six-harness `Stop` tamper diagnostics + `*.cortex-merge` handling, and `<= 2400` byte templates with verbatim historical hashes. Flag-free `git switch -c`, `PolicyControls v1.2` / `cortex policy`, and operational ergonomics stay deferred to `ADR-0011` (`MINOR`), avoiding `DEC-49AF277CBD37` umbrella drift. Sealed `ADR-0001`..`ADR-0009` stay byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `security-stride` active, anchored to `AX-001`, `AX-003`, `ADR-0005`, `DEC-49AF277CBD37`); see [Steelman Coverage](#steelman-coverage).

## Context

Live auditing across external repositories and `cortex-os` self-hosting revealed four coupled path-boundary defects:

1. **Fragmented Tables & Generic Directory Collisions:** Eleven-plus surfaces duplicate blanket locks on `profiles/**`, `scripts/**`, and `toolchains/**`, causing false-positive `EXIT 78` denials on ordinary application directories (Django `profiles/models.py`, Spring `profiles/prod.yaml`, dbt `profiles/`, JS/Python/Go/Rust `scripts/dev.sh`, Bazel/C++ `toolchains/**`, and non-governance build scripts such as `scripts/build-linux-gnu-manylinux228.sh`).
2. **Shell-`cwd`, Wildcard & Parent-Rename Evasion:** Narrowing generic root directories exposes three bypasses unless closed together: (a) relative operands after `cd`/`pushd`/`popd`/`env -C`/subshells or `args.cwd` are not rebased before leaf filtering or inline-script scanning, and leaf tables omit exact CORTEX filenames; (b) glob scanning skips `*`/`*.sh`/`*.sb`/`*.yml` under protected parents (`rm -rf .github/*`, `rm -f scripts/*`, `rm -f profiles/*.sb`, absolute/`..`-folded globs); and (c) moving/deleting parent dirs (`mv scripts scripts_bak`, `rm -rf .github`) or diffing without `--no-renames` masks protected deletions.
3. **Conflated Rule Templates:** Always-loaded templates and `cortex-workflow/SKILL.md` lump grantable `.github/workflows/**` and generic dirs into the Tier-1 bullet, discouraging proactive `ADR-0002` grants and omitting sealed-ADR immutability hints on `GeminiLegacy`.
4. **Contradictory Six-Harness `Stop` Prompts & Merge Sidecars:** Uncommitted human `/dev/tty` patches or `cortex upgrade` outputs (`*.cortex-merge`) cause all six harness `Stop` formatters to instruct agents to edit Tier-1 files directly, while fixed diagnostic caps can hide AST/suppression hits behind tamper entries.

## Decision

### 1. Universal Standard & Single Path SSOT (`cortex-core::grants::tiers`)

CORTEX-OS enforces **one universal classifier** in every repository — **zero `is_cortex_os_repo` backdoors**. `crates/cortex-core/src/grants/tiers.rs` is the sole SSOT to which every enforcement surface delegates or stays verified in lockstep:

| Precedence & Tier | Exact Universal Scope | Default Enforcement |
| :--- | :--- | :--- |
| **1. `TIER1_CORTEX_INVARIANT`** | • **CORTEX/harness dirs (any depth):** `.cortex`, `_cortex`, `_genesis`, `.agents`, `.agent`, `_agents`, `_agent`, `.antigravity-plugin`, `.gemini-plugin`, `.claude-plugin`, `.claude`, `.cursor`, `.opencode`, `.pi`, `.gemini`, `.cortex-pack`, `.container-use`, `.git`.<br>• **`TIER1_FILENAMES` (`23`, any depth, ASCII-CI + NFC):** existing 18 (`ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `grants.key`, `webauthn_creds.json`, `policy.lock.json`, `toolchains.lock.json`, `.srt-settings.json`, `opencode.json`, `opencode.jsonc`, `gemini-extension.json`, `.mcp.json`, `agents.md`, `claude.md`, `gemini.md`, `com.cortex.serve.plist`, `cortex-serve.socket`, `cortex-serve.service`) + 5 CORTEX files (`scip-macos-seatbelt.sb`, `cortex-scip-linux-sandbox.sh`, `cortex-orchestrate-guard.sh`, `cortex-toolchain-install.sh`, `cortex-ci.yml`).<br>• **`TIER1_EXACT_WS_PATHS` (`&[&[&str]]`, `6`):** `["profiles", ".srt-settings.json"]`, `["profiles", "scip-macos-seatbelt.sb"]`, `["scripts", "cortex-scip-linux-sandbox.sh"]`, `["scripts", "cortex-orchestrate-guard.sh"]`, `["scripts", "cortex-toolchain-install.sh"]`, `[".github", "workflows", "cortex-ci.yml"]`.<br>• **VCS/runtime/OS roots:** `$CORTEX_HOME/**`, `/etc`, `/System`, `/Library`, `/proc`, `/sys`, `/root`, `..`, homoglyphs, terminal controls.<br>• **Protected-Ancestor Guard** (write/destructive ops only; §2). | `EXIT 78` (`NON_GRANTABLE_INVARIANT`); never grantable. |
| **2. `TIER0_MANAGED_TEMPLATE`** | Paths tracked in `.cortex/managed.lock.json` (`ADR-0001`). | `EXIT 78`; `/dev/tty` `cortex upgrade` only. |
| **3. `TIER2_SENSITIVE_BREAK_GLASS`** | Unchanged from `ADR-0002` (`.env*` excl. templates, `~/.ssh/*`, `~/.aws/*`, credentials, shell rc files). | Read + Write denied; ephemeral single-file break-glass only. |
| **4. `TIER2_GRANTABLE`** | Root-anchored `.github/workflows/**` (excl. `cortex-ci.yml`), non-secret external host paths, bounded local Git (`add\|commit\|branch\|stash`). Generic `scripts/**` and `toolchains/**` removed. | Proactive `ADR-0002` grant; diagnostic token **`TIER2_GRANTABLE`** preserved verbatim. |
| **5. `NormalWorkspace`** | Application code and generic dirs (`profiles/**`, `scripts/**`, `toolchains/**` outside the 6 exact CORTEX files). | Allowed (`0` grant-store I/O). |

- **`governance_paths` & Sandbox Compatibility:** Remove `TIER1_WS_ROOT_DIRS` (`.container-use` stays in `TIER1_ANY_DEPTH_DIRS`). Keep `governance_paths::PROTECTED_ROOT_DIRS` exported as `pub const` narrowed to `&[".cortex-pack", ".container-use"]` and delegate `is_protected_rel_segments` to `tiers::classify_ws_rel_segments` (`EPHEMERAL_CI_SCRATCH_DIRS` stays `ci-check`-only). Sync `CANONICAL_SRT_SETTINGS_JSON`, `REQUIRED_SRT_DENY_WRITE`, `CANONICAL_CONTAINER_USE_ENV_JSON` (incl. recursive `find` lockdown), `CANONICAL_CORTEX_CI_YML`, and `scripts/cortex-orchestrate-guard.sh` to exact CORTEX files (keeping `.github/**` denied for subagents), and add the 5 newly explicit CORTEX entries to `HARNESS_V34_ADDITIVE_DENY_WRITE` so `cortex orchestrate` remains `DOC-07`-compatible on un-upgraded `v3.9.0` repos.

### 2. Defense-in-Depth Anti-Bypass Hardening (`PreToolUse` & `Stop`)

All checks evaluate `raw_tier.max_precedence(canon_tier)` over `O_NOFOLLOW`/`lstat` ancestor walks (ASCII-CI + NFC), backed by four controls:

1. **Dedicated Protected-Ancestor Guard (Strict Proper-Ancestor Boundary):** Separate write/destructive-only predicate (`is_protected_ancestor_ws_segments` / `is_protected_ancestor_dir_ctx`), **never** folded into `is_protected_segments`. Matches `[".github"]` unconditionally and `["profiles"]`/`["scripts"]` when any `TIER1_EXACT_WS_PATHS` child exists via `symlink_metadata` (fail-closed on `ws_root == None`). Fires strictly on destructive/move/link/perm/archive-extract/`find -delete` shell ops, redirections, destructive inline scripts, and non-shell mutating tools — blocking `rm -rf .github`, `mv scripts scripts_bak`, `mv profiles profiles_bak`, `cd scripts && rm -rf .` while allowing `cd scripts && ./dev.sh`, `args.cwd = "profiles"`, tests, and linters.
2. **Shell `cwd` & `args.cwd` Rebasing:** Track `(cwd_rel, dir_stack, cwd_tainted)` across `cd`/`pushd`/`popd`/`env -C`/subshell `(...)`, seeded from workspace-relative `args.cwd`; dynamic changes (`cd -`, `cd $VAR`, `cd $(...)`, globbed `cd`) set `cwd_tainted = true` (fail-closed on write/glob). Rebase relative operands (incl. `.`/`./`) **before** `looks_like_shell_path`/`looks_like_leaf_path` and into `scan_inline_script_paths`, deriving all leaf/glob tables from `TIER1_FILENAMES`.
3. **`PathContext`-Aware Wildcard Globs:** Strip workspace lexical/canonical prefixes, fold `..` (fail-closed on `..` + write glob), and block `*`/`*.sh`/`*.sb`/`*.yml`/`.*`/`**` under `.github` or protected ancestors (`rm -rf .github/*`, `rm -f scripts/*`, `rm -f /abs/ws/scripts/*`, `rm -f scripts/sub/../*`).
4. **`--no-renames` Tamper Diffs:** Pass `--no-renames` in `Stop` Step 1 (`git -c core.quotePath=false diff -z --no-renames --name-only`) and bash tamper gates while keeping `Stop` Step 3 code diffs rename-aware.

### 3. Six-Harness `Stop` Diagnostics, `*.cortex-merge` & `<= 2400` Byte Templates

1. **Unified Six-Harness `Stop` & `*.cortex-merge`:** All six harnesses (`Antigravity`, `Claude`, `Cursor`, `GeminiLegacy`, `OpenCode`, `Pi`) share `format_tier1_stop_reason` (preserving JSON `Continue` and exact tamper-vs-code counts so item caps never hide AST/suppression hits). Pure `[POLICY_TAMPER_DETECTED]` diffs tell the agent NOT to edit protected files and to ask the human operator to commit `/dev/tty` patches or remove `*.cortex-merge` sidecars. Protected `*.cortex-merge` sidecars (ASCII-CI) are always flagged (never Tier-2A-exempt) and paired with cleanup guidance in `cortex upgrade`.
2. **`<= 2400` Byte Templates & `25`-Entry `HISTORICAL_V390_HASHES`:** Rule templates and `cortex-workflow/SKILL.md` split Tier-1 invariants from Tier-2A grants (`cortex_request_access` -> `/dev/tty` `cortex grant approve <REQ_ID>`, suggesting `--ttl 15m`/`--session` with `git add`) and add a sealed-ADR immutability hint across all 6/6 harnesses (incl. `GeminiLegacy`). `cortex-adr-and-decisions/SKILL.md` and `.cursor/rules/cortex-adr.mdc` codify sealed-ADR immutability, narrow amendment vs. supersession, atomic scope, and durable-contract hygiene. Rule bodies are compressed so all rendered templates (`socratic`/`lean`, incl. Antigravity's runtime note) stay `<= 2400` bytes. All `25` verbatim `v3.9.0` hashes (10 rule templates, `.cursor/rules/cortex-adr.mdc`, 5 `cortex-workflow/SKILL.md`, 5 `cortex-adr-and-decisions/SKILL.md`, rendered `v3.9.0` `plugin.json`, `CANONICAL_CORTEX_CI_YML`, `CANONICAL_SRT_SETTINGS_JSON`, `CANONICAL_CONTAINER_USE_ENV_JSON`) enter `HISTORICAL_V390_HASHES` (`ADR-0001`), verified by an automated `100% SAFE_TEMPLATE_UPDATE` test.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0009` stay byte-immutable.

| Prior ADR | Clause Amended / Clarified | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0002`** (§1) | Narrows `profiles/*` (Tier-1) and `scripts/*` (Tier-2A) to exact CORTEX files + Protected-Ancestor Guard; notes `toolchains/**` was code-only drift never in `ADR-0002` §1. | 4-tier precedence, Tier-0/Tier-2B break-glass, `TIER2_GRANTABLE`, grant crypto, `Stop` receipts, grant-blind `ci-check`, subagent quarantine, `DOC-12`. |
| **`ADR-0005`** (§4 & Steelman) | Narrows incidental `profiles/**` Tier-1 citation to exact CORTEX files under `profiles/` + Protected-Ancestor Guard. | Schema v4, `md_sync` downgrade, `relay_sync` immunity, `ApprovalAttestation`, `AuditLedgerStore`, layered peer ancestry, 6×6 per-harness allowlists. |
| **`ADR-0007`** (§4.5 & Consequences) | Narrows `profiles/**` citation and clarifies `scripts/build-linux-gnu-manylinux228.sh` is `NormalWorkspace`; `toolchains.lock.json` and `scripts/cortex-toolchain-install.sh` stay Tier-1. | Embedded trust root, per-model isolation, ORT `1.31.0`/`api-31` ABI alignment, subagent quarantine, `DOC-05`. |
| **`ADR-0001`** (§2–§4) | Unchanged — honored via 25-entry `HISTORICAL_V390_HASHES` and merge-sidecar guidance. | Ownership manifest, `cortex upgrade`, out-of-tree backups, `DOC-10`, `DOC-11`. |

## Alternatives Considered

1. **Add an `is_cortex_os_repo` marker:** Rejected — forgeable by untrusted repos.
2. **Keep blanket `profiles/**`/`scripts/**`/`toolchains/**` locks behind grants:** Rejected — sustains ecosystem false positives and consent fatigue.
3. **Fold protected ancestors into `is_protected_segments`:** Rejected — breaks benign `cd scripts && ./dev.sh`, `args.cwd = "profiles"`, tests, and linters.
4. **Bundle `git switch -c` and `PolicyControls v1.2` here:** Rejected — violates single-axis scope (`DEC-49AF277CBD37`); deferred to `ADR-0011` (`MINOR`).

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0005`, `DEC-49AF277CBD37`) and all six blind spots (`cortex_steelman_challenge`, `one_way_door`, `security-stride` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0005`, `DEC-49AF277CBD37`** | Strictly single-axis `v3.9.1` PATCH deferring `git switch -c` and `PolicyControls v1.2` to `ADR-0011`; zero edits to `ADR-0005` 6×6 boundaries or sealed ADRs. |
| **`[1: Irreversibility & Blast Radius]` (`AX-001`)** | `0` SQLite migrations (`3.5.0-FINAL`), `0` `policy.lock.json` changes (`1.1`), clean PATCH revertability, `HARNESS_V34_ADDITIVE_DENY_WRITE` compat on un-upgraded `v3.9.0` repos, `25`-entry `HISTORICAL_V390_HASHES` upgrade/rollback. |
| **`[2: Security, Multi-Tenant & Compliance]` (`STRICT` + `ADR-0005`)** | Zero `is_cortex_os_repo` backdoor; universal classifier; `TIER2_SENSITIVE_BREAK_GLASS`, `ADR-0005` harness boundaries, `ADR-0002` session grants & subagent quarantine, and fail-closed egress intact (`0` new cloud egress). |
| **`[3: Premature Abstraction & Economics]` (`AX-003` + `DEC-49AF277CBD37`)** | >3 proven collisions (Django/Spring/dbt `profiles/`, JS/Python/Go/Rust `scripts/`, Bazel/C++ `toolchains/`, `scripts/build-linux-gnu-manylinux228.sh`); collapses 11+ tables onto 1 SSOT (`0` new crates, `< 15 ms` `PreToolUse`, `<= 2400 B` rule cap). |
| **`[security-stride #1]` BOLA / verified `tenant_id`** | Zero changes to `namespace` (`ws:<blake3>`) or session-claim auth (`ws_cap.token` / UDS `HELLO`). |
| **`[security-stride #2]` Symlink resolution & `O_NOFOLLOW`** | `raw_tier.max_precedence(canon_tier)` over `O_NOFOLLOW`/`lstat`; `TIER1_FILENAMES` + `TIER1_EXACT_WS_PATHS` (`&[&[&str]]`); write-only Protected-Ancestor Guard (`symlink_metadata`, fail-closed on `ws_root == None`); `cwd_rel`/`dir_stack`/`env -C`/subshell/`args.cwd` rebasing before leaf filtering & inline scripts; `PathContext`-aware glob hardening (`rm -rf .github/*`, absolute/`..`); `--no-renames` in Stop Step 1 & bash gates. |
| **`[security-stride #3]` Zero dynamic SQL** | `0` SQL queries added or modified (`StatelessZeroDb` hot paths remain zero-DB). |

## Consequences

- **One-way-door commitments:** Universal `cortex-core` path SSOT (`23` `TIER1_FILENAMES`, `6` `TIER1_EXACT_WS_PATHS`, zero generic-directory defaults, zero repo-marker backdoors), write-only Protected-Ancestor Guard, `PathContext`-aware glob & shell-`cwd` rebasing, `--no-renames` tamper diffing, preserved `TIER2_GRANTABLE` token, and `<= 2400` byte templates backed by `HISTORICAL_V390_HASHES`.
- **Compatibility & foundation:** Ships as `v3.9.1` (`PATCH`, `0` DB/lockfile migrations, preserved `PROTECTED_ROOT_DIRS`, un-upgraded `v3.9.0` `orchestrate` compatibility, `100% SAFE_TEMPLATE_UPDATE`) and establishes the single policy-aware seam for `ADR-0011` (`PolicyControls v1.2`) and `ADR-0012`.
