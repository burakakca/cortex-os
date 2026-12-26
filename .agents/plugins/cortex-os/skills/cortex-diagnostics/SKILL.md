---
name: cortex-diagnostics
description: Troubleshoot CORTEX-OS setups (exit 127, BUILD_HASH_MISMATCH 76, offline daemon, SCIP timeouts/egress, template drift, policy lockfiles, doctor).
---

# CORTEX-OS Diagnostics & Environment Troubleshooting

## 1. `exit status 127` & `PATH` Shadowing (`DOC-11`)
- Never edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.
- Ask the human to install `cortex` onto `PATH` (resolving duplicate `DOC-11` binaries) or pin a workstation binary path, then reload the IDE/CLI:
  ```sh
  install -m 0755 ./target/release/cortex ~/.local/bin/cortex
  cortex init --target all --pin-bin ~/.local/bin/cortex
  ```
- `--pin-bin` is host-local (`$CORTEX_HOME/upgrades/<ws>/local_prefs.json`); shared team repos should keep `--no-pin-bin` so configs stay `PATH`-resolved.

## 2. Offline Daemon, `BUILD_HASH_MISMATCH` (`EXIT 76`) & `CORTEX_EMBEDDER`
- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks serve keyword-matched `_genesis/constitution.yaml` axioms and **SSHSIG-signed** `docs/adr/*.md` (requiring `_genesis/maintainers.toml` with valid signatures; solo repos with unsigned ADRs require `cortex serve` for ADR recall), routing verified `_cortex/adr_lifecycle.json` revocations into `<revoked_decisions>`.
- Ask the human to start `cortex serve` or install the OS service (`cortex service install` / `cortex service status`), inspect `cortex status`, `cortex lint --json`, or `cortex doctor --only env|harness|governance|adr`, or review pending queues via human-only `cortex inbox`.
- **`EXIT 76` (`BUILD_HASH_MISMATCH`):** Structured MCP errors report `stale_side` (`daemon` vs `mcp_client`). Ask the human to run `cortex service restart` AND reload the IDE `cortex mcp-stdio` server; isolate dev builds with `--cortex-home <DIR>` and `--socket <PATH>`.
- Set `CORTEX_EMBEDDER=auto|neural|deterministic` to select the embedding backend; `DOC-05` and `cortex status` report `embedder_mode` and `effective_model_id`.

## 3. Managed Template Drift & Upgrades (`DOC-10`)
- Preview and apply non-destructive updates in `/dev/tty` (add `--refresh-service-unit` when switching binary path; `--profile`, `--oss-contributor`/`--no-oss-contributor`, and `--pin-bin`/`--no-pin-bin` persist automatically; `--backup-db` forces an SQLite snapshot):
  ```sh
  cortex upgrade --dry-run --restart-service
  cortex upgrade --restart-service
  ```
- Reconcile `*.cortex-merge` sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A allows `--accept-template` only). `DOC-10` also lists pending `PROVISIONAL` ADRs.

## 4. Grants (`DOC-12`), Policy Lockfile (`DOC-13`) & ADR Health (`DOC-14`)
- **`DOC-12` (Grants):** Audits `$CORTEX_HOME/grants/` permissions, `grants.key` MAC integrity, expired/overdue standing grants (`> 90d`), and `HEAD`-bound receipts. Maintain in `/dev/tty` via `cortex grant list|review|revoke|prune`.
- **`DOC-13` (Policy Lockfile):** Verifies `policy.lock.json` (`1.1`–`1.3`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, plus locked axioms, `rule_severities`, egress floors, custom path tiers, and Git/host posture. Manage in `/dev/tty` via `cortex policy show|verify|reseal|protect|relax-default|ci-block-tier2a|external-host|git-local-write|sign`.
- **`DOC-14` (ADR & Rule-Enforcement Health):** Advisory (`EXIT 0`) check over `docs/adr/` and `.cortex/rules/**` covering broken stamps, duplicate UIDs, DB sync drift, dead `path_globs`, broken file/SCIP citations, lifecycle ledger state, active `CONFLICTS_WITH`, `enforced_in_ci_adrs`/`advisory_enforced_adrs` badges, and `RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, and `ADR_VERIFIED_BY_MISMATCH`. Prefer MCP `cortex_adr_health` in sandboxed agent shells and `cortex adr health --json` / `--strict` in terminals or CI.

## 5. SCIP Indexing, `DOC-05` & `cloud_llm` Egress Visibility
- **`DOC-05` Indexer Probe:** Resolves project indexers on workspace-sanitized `PATH` (stripping `mise/shims`) and probes `rustup` proxies read-only; if absent, run `rustup component add rust-analyzer` (or the ecosystem indexer reported by `DOC-05`).
- **macOS Seatbelt & Cold Timeouts (`--timeout`):** Runs offline (`CARGO_NET_OFFLINE=true`), strips `mise/shims`, and preserves warm `SCIP_TARGET_DIR` caches on `EXIT 77` (`timed_out: true`). Retry in `/dev/tty` with `cortex scip index --timeout 600` (humans `1..=1800s`; subagents capped `<= 180s`).
- **Hidden SCIP Symbols in `cloud_llm`:** SCIP symbols default fail-closed to `local_only`. Ask the human to set `scip_sensitivity: shareable` (or `public`) in Tier-1 `_genesis/constitution.yaml` (unless `policy.lock.json` locks `egress_mode: strictly_local`) and re-index with `cortex scip index`.

## 6. Canonical Exit Codes (`DOC-01..DOC-14` & SCIP)
- `64`: Shallow clone (`git fetch --unshallow`) or invalid config / `CORTEX_EMBEDDER`.
- `71`: Nested macOS Seatbelt detected; run SCIP via `cortex serve`.
- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).
- `76`: `BUILD_HASH_MISMATCH` / IPC protocol skew — run `cortex service restart` and reload IDE `cortex mcp-stdio`.
- `77`: Missing Linux `bwrap`/`OverlayFS` prerequisite (`DOC-03`), or SCIP timeout (retry with `--timeout <SECS>`).
- `78`: `POLICY_TAMPER_DETECTED` — symlink/permission tampering, weakened sandbox, `DOC-09` MCP pin mismatch, `DOC-12` grant tamper, `DOC-13` `policy.lock.json` drift, or unauthorized `--sensitivity` relaxation.
