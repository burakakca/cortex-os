---
uid: ADR-20261223-169E42
title: "Tier-A PID-1 trusted session root allowlist, multi-hop chain verification, detached multiplexer exclusion, and O_NOFOLLOW user-root checks"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs
  - crates/cortex-cli/src/ipc/peer_process/ancestry.rs
risk_tags:
  - security
  - governance
  - process-ancestry
  - one_way_door
assumptions:
  - "Tier-A human governance CLI mutations, `rpc_admin`, `Shutdown`, and privileged `RunScip` continue requiring `PeerTraceInspection::Clean` via OS peer ancestry inspection."
  - "Detached unprivileged multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`) remain reachable by clean-env interactive workflows via Tier-C `CleanEnvOrphan` (`ADR-20261222-29EB87`) and explicit `/dev/tty` `ADR-0027` session re-authentication rather than self-authenticating as PID-1 Tier-A roots."
revisit_if:
  - Host operating systems introduce cryptographically verifiable per-session kernel ancestry tokens that supersede executable-path PID-1 root classification.
  - New first-party desktop terminal or IDE bundles require explicit admission into the compiled macOS or Linux trusted-root allowlist.
cortex_stamp: 4570da1cac21d8d7f2c076088d2e1802e1f06e28577da8c5448986ebda47e87b
stamped_blake3: 4570da1cac21d8d7f2c076088d2e1802e1f06e28577da8c5448986ebda47e87b
stamped_at: 2026-12-23T20:22:37.860845000Z
cortex_bound_blake3: cebf50c574f740382b7e7adb8b2d771e9e53780317da01a9fe87bc4741c6649f
---

# ADR-20261223-169E42: Tier-A PID-1 Trusted Session Root Allowlist, Multi-Hop Chain Verification, Detached Multiplexer Exclusion & `O_NOFOLLOW` User-Root Checks

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR (`0` Rust edits, `0` SQLite schema migrations, `0` `policy.lock.json` changes, `0` `unsafe` code changes): extracts and updates the Tier-A layered OS peer ancestry and PID-1 trusted session root verification contract from superseded umbrella `ADR-0005` into a dedicated 2-file ADR anchored strictly to `crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs` and `crates/cortex-cli/src/ipc/peer_process/ancestry.rs`, accurately documenting the live exclusion of unprivileged detached multiplexers, bounded macOS user-owned bundle checks, root-owned site-local overrides, and core `verify_pid1_root_chain` invariants. Companion ADRs `ADR-20261223-80D037` (storage & epistemic authority, superseding `ADR-0005`) and `ADR-20261223-6C3FEB` (6x6 per-harness runtime path isolation) cover the remaining retired axes, while `ADR-20261222-29EB87` and `ADR-0027` continue governing 3-tier `PeerAncestryTier` decoupling and orphan-parent re-authentication.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-169E42`, `rust-governance-kernel` active, anchored to `AX-001`, `AX-002`, `ADR-20261222-29EB87`, `ADR-0005`, and 1-hop SCIP callers in `ancestry.rs`); every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0005` originally listed `tmux` and `screen` inside its compiled PID-1 trusted session root allowlist for macOS and Linux. Subsequent security hardening demonstrated that trusting unprivileged detached multiplexers as self-authenticating PID-1 roots enables a multi-hop clean-environment quarantine escape (`env -i tmux -L sub new-session -d` reparents under PID 1 with an empty environment). Live `crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs` therefore removed `tmux`, `screen`, `zellij`, and `wezterm-mux-server` from the compiled allowlist, added `O_NOFOLLOW` non-world-writable user-root verification for macOS `~/Applications/*.app` and `iTermServer-*`, added the root-owned `/etc/cortex/trusted_session_roots` escape hatch, and paired with `ADR-0027` and `ADR-20261222-29EB87` so legitimate multiplexer and user-space harness workflows remain ergonomic without granting Tier-A authority.

As `ADR-0005` is superseded by `ADR-20261223-80D037`, codifying the exact live Tier-A PID-1 chain and trusted-root contract in its own focused 2-file ADR eliminates contradictory `tmux`/`screen` prose and ensures edits to `trusted_roots.rs` and `ancestry.rs` always recall the true Tier-A trust boundary.

## Decision

### 1. Unsafe Path, Generic Shell & Detached Multiplexer Exclusion (`trusted_roots.rs`)

- **Fail-Closed Path Hygiene (`has_unsafe_exe_path`):** Every candidate PID-1 root executable path MUST be non-empty, absolute (leading `/`), free of NUL bytes, free of `..` parent components, and must not end with `" (deleted)"`.
- **Unconditional Generic Shell & Interpreter Rejection (`is_generic_shell_or_interpreter_name`):** Generic shells, script interpreters, and launcher utilities (`sh`, `bash`, `zsh`, `dash`, `fish`, `ash`, `ksh`, `mksh`, `csh`, `tcsh`, `python*`, `node`, `nodejs`, `deno`, `bun`, `ruby`, `perl`, `php`, `env`, `nohup`, `setsid`, `timeout`, `xargs`, `cortex`) MUST NEVER be admitted as compiled PID-1 trusted session roots on either macOS or Linux.
- **Unconditional Detached Multiplexer Exclusion:** Unprivileged user-spawned detached multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`) MUST remain excluded from compiled self-authenticating PID-1 roots so clean-environment detached server launches can never launder quarantined subagents into Tier-A `VerifiedHumanParent`. Operators using detached multiplexers rely on Tier-C `CleanEnvOrphan` (`ADR-20261222-29EB87`), explicit `/dev/tty` `ADR-0027` session re-authentication for Tier-B grants, or explicit root-owned site policy (§3).

### 2. Compiled Platform Prefix & Bounded macOS User-Root Allowlists

- **macOS System & Application Roots (`is_trusted_macos_root_path`):** Admit verified executable paths strictly under system/application/package prefixes (`/System/`, `/Applications/`, `/usr/bin/`, `/usr/sbin/`, `/usr/libexec/`, `/opt/homebrew/`, `/usr/local/bin/`, `/usr/local/Cellar/`, `/usr/local/opt/`, `/nix/store/`) matching either a known `.app` bundle (`is_known_macos_app_bundle`) or an explicitly allowlisted session/terminal/IDE/SSH basename (`loginwindow`, `WindowServer`, `Terminal`, `iTerm2`, `WezTerm`, `wezterm-gui`, `Alacritty`, `alacritty`, `kitty`, `Ghostty`, `ghostty`, `sshd`, `sshd-session`, `sshd-keygen-wrapper`, `login`, `Cursor`, `Code`, `Antigravity`, `zed`).
- **Bounded macOS User-Owned Roots (`is_trusted_macos_user_root_path` & `verify_user_owned_non_symlink_exe`):** Outside system prefixes, require `info.uid == expected_uid` and a non-generic basename (`!is_generic_shell_or_interpreter_name(base)`), and admit ONLY two bounded user-owned executable layouts rooted strictly beneath the authoritative `getpwuid_r` home directory (`ADR-20261222-29EB87`, never ambient `HOME`):
  1. `~/Applications/<KnownBundle>.app/Contents/{MacOS,Frameworks,Helpers}/...` where `<KnownBundle>` matches `is_known_macos_app_bundle`; or
  2. `~/Library/Application Support/iTerm2/iTermServer-<suffix>` with a non-empty `<= 64`-byte ASCII alphanumeric/`.`, `-`, `_` suffix (`is_valid_iterm_server_name`).
  - Every walked segment from `home` down to the executable MUST pass `symlink_metadata` verifying zero symlinks, `uid == expected_uid`, and non-world-writable mode `(mode & 0o002) == 0`, followed by re-opening the leaf with `O_NOFOLLOW | O_NONBLOCK` and re-verifying regular-file type, UID ownership, and non-world-writable mode to defeat symlink-swap TOCTOU.
- **Linux Trusted Roots (`is_trusted_linux_root_path`):** Admit only verified non-generic executables matching allowlisted Linux session managers, terminals, IDEs, and login/SSH daemons under standard system/package prefixes (`/usr/lib/systemd/`, `/lib/systemd/`, `/usr/bin/`, `/bin/`, `/usr/sbin/`, `/sbin/`, `/usr/libexec/`, `/usr/local/bin/`, `/nix/store/`, `/run/current-system/sw/bin/`, `/opt/` for allowlisted IDE/terminal basenames, `/usr/share/{code,code-insiders,cursor,antigravity}/`, `/usr/lib/gnome-terminal/`), plus the exact non-wildcard canonical path `/opt/hca/hosted-compute-agent` for GitHub-hosted Linux runner supervisors. Arbitrary `/tmp` or workspace executables fail closed.

### 3. Root-Owned Site-Local Override With Zero Environment-Variable Trust (`load_admin_trusted_session_roots`)

- Optional site-local trusted session root executable paths are loaded **exclusively** from `/etc/cortex/trusted_session_roots` (`load_admin_trusted_session_roots`), never from ambient environment variables or user-writable config files (`AX-002`).
- Reading `/etc/cortex/trusted_session_roots` MUST fail closed (returning an empty list) unless the path passes `symlink_metadata` as a regular non-symlink file, opens with `O_NOFOLLOW | O_NONBLOCK`, verifies `fstat` regular file, `uid == 0`, non-group/world-writable `(mode & 0o022) == 0`, and bounded size `<= 16 KiB` (`16_384` bytes) — skipping blank and `#` comment lines, loading trimmed absolute paths free of `..`, and rejecting any `has_unsafe_exe_path` violation at match time inside `is_trusted_session_root_with_home`.

### 4. Tier-A Multi-Hop & PID-1 Chain Verification (`ancestry.rs`)

- **Bounded Per-Hop Inspection:** `inspect_peer_process_ancestry` walks up to `MAX_PEER_ANCESTOR_HOPS` (`8`) same-UID ancestors reading kernel process metadata (`read_proc_info`) and bounded environment buffers (`MAX_PEER_ENV_BYTES` = `256 KiB`), returning `PeerTraceInspection::FoundTrace` immediately on any `CORTEX_ORIGIN_TRACE_ID` hit and failing closed (`Unverified`) on hop overflow, cycles, unreadable metadata/environments, or foreign non-root UIDs.
- **Direct PID-1 Reparenting Rejection:** Inside `verify_pid1_root_chain`, `hop <= 1 || chain.len() < 2` (direct reparenting or daemonization under PID 1) ALWAYS returns `PeerTraceInspection::Unverified` for Tier A.
- **Detached `setsid()` Orphan Rejection (`is_detached_setsid_session`):** Any process with `sid != 0 && pid == sid && !has_controlling_tty` reparented at `parent.ppid <= 1` (or at the PID-1 root ancestor) fails closed as `Unverified` unless explicitly verified by `is_trusted_session_root_with_home`.
- **Linux `systemd --user` Subreaper Child Verification:** Because Linux `systemd --user` runs with `PR_SET_CHILD_SUBREAPER`, whenever `is_systemd_user_root(root_ancestor)` holds on Linux, `verify_pid1_root_chain` MUST reject direct reparenting (`chain.len() == 2`) AND unconditionally verify that `systemd --user`'s direct child in the chain (`chain[chain.len() - 2]`) passes `is_trusted_session_root_with_home`.
- **Session Leadership / Controlling-TTY Gate:** Even when the PID-1 root matches the trusted allowlist, `verify_pid1_root_chain` requires `root_ancestor.uid == 0`, session leadership (`sid != 0 && pid == sid`), process-group leadership (`pgid != 0 && pid == pgid`), or a controlling TTY on the root or an ancestor in `chain`, returning `Unverified` otherwise.

## Alternatives Considered

1. **Re-Admit `tmux` and `screen` to the Compiled PID-1 Allowlist:** Rejected — re-opens the clean-environment detached-multiplexer quarantine bypass (`env -i tmux -L sub new-session -d`), granting Tier-A human-parent trust to any reparented child process.
2. **Allow Ambient Environment Variable Overrides for Custom Terminals/IDEs:** Rejected (`AX-002`) — child processes and compromised hooks can trivially set environment variables to self-whitelist arbitrary `/tmp` binaries.
3. **Fold This Contract Into `ADR-20261223-6C3FEB` (Per-Harness Runtime Paths):** Rejected — OS process ancestry root verification (`trusted_roots.rs`) and `PreToolUse` filesystem runtime allowlists (`harness_runtime_paths.rs`) belong to separate enforcement planes and must remain independently scoped single-axis ADRs.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-20261222-29EB87`, `ADR-0005`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus 1-hop SCIP callers in `ancestry.rs`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Symlink, `O_NOFOLLOW | O_NONBLOCK`, `fstat`/UID fail-closed guarantees** | Preserves every `AX-001` check verbatim: `verify_user_owned_non_symlink_exe` walks every ancestor component from `getpwuid_r` home rejecting symlinks, UID mismatches, and `(mode & 0o002) != 0` before `O_NOFOLLOW | O_NONBLOCK` leaf verification; `load_admin_trusted_session_roots` enforces `O_NOFOLLOW | O_NONBLOCK`, `uid == 0`, `(mode & 0o022) == 0`, and `<= 16 KiB` cap. Any parse or I/O error fails closed (`false` / empty override list). |
| **`[2: Secondary Axiom (AX-002)]` Anti-self-approval & zero ambient env-var bypasses** | Drafted strictly `PROVISIONAL` awaiting human `/dev/tty` sealing (`0` code edits). Excludes detached multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`) and generic shells from Tier-A PID-1 self-authentication and bans environment-variable root overrides unconditionally. |
| **`[3: Bi-Directional Premise Check (ADR-20261222-29EB87)]` Alignment with decoupled 3-tier ancestry & `getpwuid_r` home** | Fully upholds `ADR-20261222-29EB87`: production callers pass authoritative `getpwuid_r` home into `is_trusted_session_root_with_home`, `verify_user_owned_non_symlink_exe` enforces `(mode & 0o002) == 0`, and non-allowlisted user-space harnesses/multiplexers continue falling cleanly into Tier-C `CleanEnvOrphan` (never Tier-A `VerifiedHumanParent`). |
| **`[rust-governance-kernel #1–#5]` FS fail-closed, anti-self-approval, `cloud_llm` privacy, zero `unsafe`/modularity, N-1 compatibility** | Pure documentation/governance contract (`0` Rust changes): `#![forbid(unsafe_code)]` in `trusted_roots.rs`, `StatelessZeroDb` zero-DB execution, `0` network/cloud egress, `0` SQLite/lockfile/manifest schema changes, and `0` LOC growth. |
| **`[SCIP 1-hop callers]` `ancestry` & `classify_peer_ancestry_tier` (`crates/cortex-cli/src/ipc/peer_process/ancestry.rs`)** | Zero function signatures or behavioral contracts change in `trusted_roots.rs` (`is_trusted_session_root_with_home`, `is_systemd_user_root`, `load_admin_trusted_session_roots`, `has_unsafe_exe_path`), keeping `ancestry.rs` and `classify_peer_ancestry_tier` 100% compatible. |

## Consequences

- **One-way-door commitments:** Tier-A PID-1 root and chain verification in `trusted_roots.rs` and `ancestry.rs` permanently excludes generic shells/interpreters and unprivileged detached multiplexers (`tmux`, `screen`, `zellij`, `wezterm-mux-server`), bounds macOS user-owned roots to `O_NOFOLLOW` + EUID + non-world-writable `~/Applications/<KnownBundle>.app` and `iTermServer-*` rooted in authoritative `getpwuid_r` home, restricts site-local overrides strictly to root-owned, non-group/world-writable, `<= 16 KiB` `/etc/cortex/trusted_session_roots`, and preserves bounded 8-hop kernel env walking, direct PID-1 / detached `setsid()` rejection, Linux `systemd --user` direct-child verification, and session/TTY leadership checks.
- **Recall & governance impact:** Scoped strictly to `2` exact files (`crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs` and `crates/cortex-cli/src/ipc/peer_process/ancestry.rs`), preventing stale `ADR-0005` `tmux`/`screen` text from contradicting live code while preserving every Tier-A ancestry invariant with minimal blast radius.
- **Verification contract:** Existing unit suites in `crates/cortex-cli/src/ipc/peer_process/tests.rs` continue verifying macOS/Linux trusted-root admission, detached multiplexer and generic-shell rejection, symlink/world-writable user-root denial, and root-owned `/etc/cortex/trusted_session_roots` validation.
