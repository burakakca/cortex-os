---
name: cortex-diagnostics
description: Troubleshooting CORTEX-OS agent setups including exit status 127, offline cortex serve UDS socket fallback, cortex service background activation, cortex upgrade template drift, and cortex doctor DOC-01..DOC-13 checks.
---

# CORTEX-OS Diagnostics & Environment Troubleshooting

## 1. Fixing `exit status 127` (`cortex: command not found`) & `PATH` Shadowing (`DOC-11`)
- Do NOT edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.
- Ask the user to install `cortex` onto their `PATH` (or pin the binary path), resolve any `DOC-11` duplicate `cortex` binaries on `PATH`, and reload their IDE/CLI:
  ```sh
  install -m 0755 ./target/release/cortex ~/.local/bin/cortex
  cortex bootstrap --target all --pin-bin ~/.local/bin/cortex
  ```

## 2. Offline `cortex serve` UDS Socket & Background Service
- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks are serving read-only `_genesis/constitution.yaml` and stamped `docs/adr/*.md` without SQLite.
- Ask the user to start the local daemon (`cortex serve`), install the persistent OS background service (`cortex service install` for macOS `launchd` or Linux `systemd --user`; check with `cortex service status`), or inspect health via `cortex status` and `cortex doctor`.

## 3. Template Drift & Non-Destructive Upgrades (`DOC-10`)
- When `cortex doctor` (`DOC-10`) reports managed template drift or version skew, ask the user to preview and apply non-destructive updates in their own terminal:
  ```sh
  cortex upgrade --dry-run
  cortex upgrade
  ```
- `DOC-10` also passively surfaces pending unstamped `PROVISIONAL` ADRs in `docs/adr/`.

## 4. Scoped Access Grants Audit (`DOC-12`)
- `DOC-12` audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts.
- Ask the human user to inspect or maintain grants in `/dev/tty` via `cortex grant list`, `cortex grant review`, `cortex grant revoke <ID>`, or `cortex grant prune`.

## 5. Policy Lockfile & Required Axioms Integrity (`DOC-13`)
- `DOC-13` verifies `policy.lock.json` (`schema_version = "1.1"`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, along with locked `required_axiom_ids`, `rule_severities`, and `egress_mode` floors.
- Legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade`; intentional governance edits must be re-sealed in `/dev/tty` via `cortex init --write-policy-lock`.

## 6. Canonical `cortex doctor` (`DOC-01..DOC-13`) Exit Codes
- `64`: Shallow clone (`.git/shallow` -> `git fetch --unshallow`) or invalid configuration.
- `71`: Nested macOS XNU Seatbelt detected; run SCIP via `cortex serve`.
- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).
- `77`: Linux `bwrap` / `OverlayFS` sandbox prerequisite missing (`DOC-03`).
- `78`: `POLICY_TAMPER_DETECTED` — symlink, unsafe `0600`/`0700` permission, weakened sandbox profile, `DOC-09` third-party MCP tool-poisoning / pin mismatch, `DOC-12` tampered grant MAC / permissions, or `DOC-13` `policy.lock.json` v1.1 drift / missing required axiom.
