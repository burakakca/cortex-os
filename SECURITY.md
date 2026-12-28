# Security Policy

CORTEX-OS is a local-first, single-binary Rust engineering kernel (`#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli`, with all OS-FFI `unsafe` calls isolated in `crates/cortex-sys`). Security boundaries, threat models, and trust invariants are documented in [Security Hardening & Trust Boundaries](docs/internals/security-hardening-and-trust-boundaries.md).

## Supported Versions

Security fixes are maintained on the latest `3.x` release line (`main`):

| Version | Supported |
| :--- | :---: |
| Latest `v3.x` (`main`) | Yes |
| Older `v3.x` releases | Upgrade to latest `v3.x` |

## Reporting a Vulnerability

**Do not open a public GitHub issue for suspected security vulnerabilities**, including:

- Hook or shell-lexer bypasses (`PreToolUse`, `Stop`, `ci-check`, `orchestrate` quarantine)
- Symlink / `O_NOFOLLOW`, `0600` UDS IPC, or layered OS peer ancestry escapes
- `policy.lock.json` ratchet smuggling, SSHSIG/quorum bypasses, or `local_only` egress leaks
- `toolchains.lock.json` SHA-256 verification or sandbox (`Seatbelt` / `bwrap` / `srt`) escapes

To report a vulnerability privately:

1. Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on the repository.
2. Include the affected `cortex --version` output, reproduction steps or minimal proof-of-concept, and expected vs. observed exit code or behavior.
3. Maintainers acknowledge reports within **72 hours**, coordinate a fix and regression test before disclosure, and credit reporters unless anonymity is requested.

## Security Architecture & Verification

- [Security Hardening & Trust Boundaries](docs/internals/security-hardening-and-trust-boundaries.md)
- [Epistemic Acceptance Gates & Team ADR Governance](docs/internals/epistemic-acceptance-gates.md)
- [Documentation Index & Sealed ADRs](docs/README.md)
