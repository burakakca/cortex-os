---
name: cortex-diagnostics
description: Troubleshooting CORTEX-OS agent setups including exit status 127, EXIT 76 BUILD_HASH_MISMATCH, offline cortex serve UDS socket fallback, CORTEX_EMBEDDER modes, SCIP indexing/timeouts/egress visibility, cortex service activation, cortex upgrade --restart-service drift, policy lockfiles, and cortex doctor DOC-01..DOC-14 checks.
---

# CORTEX-OS Diagnostics & Environment Troubleshooting

## 1. Fixing `exit status 127` (`cortex: command not found`) & `PATH` Shadowing (`DOC-11`)
- Do NOT edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.
- Ask the user to install `cortex` onto their `PATH` (or pin the binary path), resolve any `DOC-11` duplicate `cortex` binaries on `PATH`, and reload their IDE/CLI:
  ```sh
  install -m 0755 ./target/release/cortex ~/.local/bin/cortex
  cortex init --target all --pin-bin ~/.local/bin/cortex
  ```
- Note: `--pin-bin` is workstation-scoped (persisted in `$CORTEX_HOME/upgrades/<ws>/local_prefs.json`); shared team repos should prefer `--no-pin-bin` so harness configs stay `PATH`-resolved (`"cortex"`).

## 2. Offline `cortex serve` UDS Socket, `BUILD_HASH_MISMATCH` (`EXIT 76`), Service & `CORTEX_EMBEDDER`
- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks serve read-only keyword-matched `_genesis/constitution.yaml` axioms and **SSHSIG-signed** `docs/adr/*.md` (requiring `_genesis/maintainers.toml` with valid maintainer signatures; solo repos with unsigned ADRs require `cortex serve` for ADR recall) without SQLite, routing verified `_cortex/adr_lifecycle.json` revocations into `<revoked_decisions>`.
- Ask the user to start the local daemon (`cortex serve`), install the persistent OS background service (`cortex service install` for macOS `launchd` or Linux `systemd --user`; check with `cortex service status`), inspect health via `cortex status`, `cortex lint --json`, or scoped `cortex doctor --only env|harness|governance|adr`, or review all pending governance queues in one view via human-only `cortex inbox`.
- **`EXIT 76` (`BUILD_HASH_MISMATCH`):** After upgrading or rebuilding `cortex`, the running daemon and any long-lived IDE MCP bridge (`cortex mcp-stdio`) may hold stale binary digests (structured MCP errors indicate whether `stale_side` is `daemon` or `mcp_client`). Ask the user to run `cortex service restart` AND reload the IDE/editor MCP server so client and daemon digests match; isolate development builds with `--cortex-home <DIR>` and `--socket <PATH>`.
- Set `CORTEX_EMBEDDER=auto|neural|deterministic` (`--embedder` overrides env on `cortex eval`) to control the local embedding backend; `cortex status` and `cortex doctor` (`DOC-05`) report `embedder_mode`, `effective_model_id`, and `passive U-Gate disabled (non-neural)` whenever a non-neural embedder is active.

## 3. Template Drift & Non-Destructive Upgrades (`DOC-10`)
- When `cortex doctor` (`DOC-10`) reports managed template drift or version skew, ask the user to preview and apply non-destructive updates in their own terminal (use `--restart-service` to stop and restart an installed OS daemon service cleanly, and add `--refresh-service-unit` when switching the installed `cortex` binary path):
  ```sh
  cortex upgrade --dry-run --restart-service
  cortex upgrade --restart-service
  ```
- **Profile Preservation & Overrides:** `cortex upgrade` preserves your recorded bootstrap profile (`--profile <default|lean>`, `--oss-contributor` / `--no-oss-contributor`) and host-local `--pin-bin` / `--no-pin-bin` preference automatically; pass those flags explicitly only when intentionally changing profiles, or `--backup-db` to force an SQLite snapshot even on `0`-migration upgrades.
- **Reconciling `*.cortex-merge` Sidecars:** Reconcile customized managed files via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A security kernels allow `--accept-template` only; verified Category B/C customizations stay tracked across future upgrades without re-triggering drift loops).
- `DOC-10` also passively surfaces pending unstamped `PROVISIONAL` ADRs in `docs/adr/`.

## 4. Scoped Access Grants Audit (`DOC-12`)
- `DOC-12` audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts.
- Ask the human user to inspect or maintain grants in `/dev/tty` via `cortex grant list`, `cortex grant review <ID>`, `cortex grant revoke <ID>`, or `cortex grant prune`.

## 5. Policy Lockfile, Custom Path Tiers & Required Axioms Integrity (`DOC-13`)
- `DOC-13` verifies `policy.lock.json` (`schema_version = "1.1" | "1.2" | "1.3"`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, along with locked `required_axiom_ids`, `rule_severities`, `egress_mode` floors, `parent_controls_floor`, v1.2 custom repo path tiers (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`), and v1.3 posture fields (`external_host_policy`, `git_local_write_policy`).
- Legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade`; intentional governance edits, custom path policies, or posture locks must be managed strictly in human `/dev/tty` via `cortex policy show|verify|reseal|protect|relax-default|ci-block-tier2a|external-host|git-local-write|sign` (or `cortex init --write-policy-lock`).

## 6. ADR Health & Codebase-Reality Drift (`DOC-14`)
- `DOC-14` runs a strictly advisory (`ok` or `warn`, `EXIT 0`, zero SQLite sidecars created) preflight over `docs/adr/` checking broken stamps, duplicate UIDs, SQLite sync drift, dangling links, dead `path_globs`, broken file citations, `HEAD`-fresh SCIP symbol drift, review horizons, scoped churn, decision unit conflicts, and `_cortex/adr_lifecycle.json` state (`ADR_CONTESTED`, `ADR_LIFECYCLE_INVALID`, `ADR_LIFECYCLE_UNPINNED`).
- In sandboxed agent sessions where `$CORTEX_HOME` is restricted, prefer read-only MCP `cortex_adr_health` (`strict: false|true`) for full daemon-backed DB sync, SCIP symbol drift, active `CONFLICTS_WITH`, and verified solo lifecycle pin checks (automatically degrading to zero-DB offline checks with `offline_stateless: true` and an explicit solo-pin caveat when `cortex serve` is offline). Run read-only CLI `cortex adr health --json` (or `cortex adr health --strict` for non-zero exit on findings) directly in unsandboxed terminals or CI.

## 7. SCIP Indexing, `DOC-05` & `cloud_llm` Egress Visibility
- **`DOC-05` Sanitized Host Indexer & `rustup` Proxy Probe:** `DOC-05` resolves project indexers across workspace-sanitized `PATH` (stripping relative/`..`, workspace-contained directories, and `mise/shims`) and probes `rust-analyzer` `rustup` proxies read-only via `rustup which --toolchain <resolved> rust-analyzer` (zero surprise downloads, advisory `EXIT 0`). If reported `absent`, run `rustup component add rust-analyzer` (or install the ecosystem indexer shown by `DOC-05`).
- **macOS Seatbelt Isolation & Cold-Build Timeouts (`--timeout`):** macOS SCIP indexing sets `CARGO_NET_OFFLINE=true` unconditionally under `(deny network*)`, strips `mise/shims`, appends verified ecosystem `PATH` fallbacks, and isolates ephemeral `XDG_{CONFIG,CACHE,STATE}_HOME` inside `$SCIP_TMP_DIR`. Cold builds exceeding the `180s` default exit `77` (`timed_out: true`) while preserving the warm `SCIP_TARGET_DIR` cache — retry in `/dev/tty` with `cortex scip index --timeout 600` (humans: `1..=1800s`; subagents capped `<= 180s`). Use `--cortex-home <DIR>` to isolate dev DBs, caches, models, and default socket.
- **Zero SCIP Symbols in `cloud_llm` Harnesses:** SCIP symbols default fail-closed to `local_only` and stay hidden in `cloud_llm` MCP sessions (`recall_context`, `cortex_socratic_explain`, `cortex_steelman_challenge`) until a human operator sets `scip_sensitivity: shareable` (or `public`) in Tier-1 `_genesis/constitution.yaml` in `/dev/tty` (unless `policy.lock.json` locks `egress_mode: strictly_local`) and re-indexes with `cortex scip index`. CLI `--sensitivity` is strictly tightening-only (e.g., `--sensitivity local-only` for a single run).

## 8. Canonical `cortex doctor` (`DOC-01..DOC-14`) & SCIP Exit Codes
- `64`: Shallow clone (`.git/shallow` -> `git fetch --unshallow`) or invalid configuration (including invalid `CORTEX_EMBEDDER`).
- `71`: Nested macOS XNU Seatbelt detected; run SCIP via `cortex serve`.
- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).
- `76`: `CORTEX_ERR_IPC_PROTOCOL` / `BUILD_HASH_MISMATCH` — restart daemon (`cortex service restart`) and reload IDE `cortex mcp-stdio` (`--json` on `status`/`recall`/`scip` emits structured error JSON).
- `77`: Linux `bwrap` / `OverlayFS` sandbox prerequisite missing (`DOC-03`), or SCIP indexer timed out (`timed_out: true` -> retry with `--timeout <SECS>`).
- `78`: `POLICY_TAMPER_DETECTED` — symlink, unsafe `0600`/`0700` permission, weakened sandbox profile, `DOC-09` third-party MCP tool-poisoning / pin mismatch, `DOC-12` tampered grant MAC / permissions, `DOC-13` `policy.lock.json` v1.1/v1.2/v1.3 drift / missing required axiom, or unauthorized `--sensitivity` relaxation above repo ceiling.
