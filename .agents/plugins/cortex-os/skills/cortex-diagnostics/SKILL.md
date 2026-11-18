---
name: cortex-diagnostics
description: Troubleshooting CORTEX-OS agent setups including exit status 127 (cortex missing from PATH), offline cortex serve UDS socket stateless fallback, and cortex doctor DOC-01..DOC-09 exit codes.
---

# CORTEX-OS Diagnostics & Environment Troubleshooting

## 1. Fixing `exit status 127` (`cortex: command not found`)
- Do NOT edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.
- Ask the user to install `cortex` onto their `PATH` (or pin the binary path) and reload their IDE/CLI:
  ```sh
  install -m 0755 ./target/release/cortex ~/.local/bin/cortex
  cortex bootstrap --target all --pin-bin ~/.local/bin/cortex
  ```

## 2. Offline `cortex serve` UDS Socket
- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks are serving read-only `_genesis/constitution.yaml` and stamped `docs/adr/*.md` without SQLite.
- Ask the user to start the local daemon (`cortex serve`) or verify health via `cortex status` and `cortex doctor`.

## 3. Canonical `cortex doctor` (`DOC-01..DOC-09`) Exit Codes
- `64`: Shallow clone (`.git/shallow` -> `git fetch --unshallow`) or invalid configuration.
- `71`: Nested macOS XNU Seatbelt detected; run SCIP via `cortex serve`.
- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).
- `77`: Linux `bwrap` / `OverlayFS` sandbox prerequisite missing (`DOC-03`).
- `78`: `POLICY_TAMPER_DETECTED` — symlink, unsafe `0600`/`0700` permission, weakened sandbox profile, or `DOC-09` third-party MCP tool-poisoning / pin mismatch.
