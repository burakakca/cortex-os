---
name: cortex-adr-and-decisions
description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting PROVISIONAL ADRs in docs/adr/, enforcing the hard stop before coding, and preparing human /dev/tty cortex decide and cortex adr stamp commands.
---

# CORTEX-OS ADR & Architectural Decision Workflow

## 1. Pre-Decision Recall & Steelman Gate
1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.
2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.

## 2. Drafting `PROVISIONAL` ADRs Safely & Hard Stop Before Coding (`one_way_door` Gate)
- Never write to `_cortex/decisions/**` (protected by `EXIT 78`).
- When drafting an ADR file, create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: "PROVISIONAL"` in YAML frontmatter.
- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-XXXX-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.

## 3. Git Lifecycle & Human `/dev/tty` Sealing
- **Immediate Seal (default):** Provide the exact terminal commands for the human maintainer to record and stamp the decision via `/dev/tty` PIN verification (pass `--db <PATH>` for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` when `maintainers.toml` SSHSIG signing is active):
  ```sh
  cortex decide --title "<TITLE>" --body "<SUMMARY>" --reversibility one_way_door --sensitivity shareable
  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged
  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m "docs(adr): seal ADR-XXXX"
  ```
  Note: `cortex adr stamp --staged` only inspects staged ADR files and skips untracked or unstaged files.
- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex doctor` (`DOC-10`) and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.
