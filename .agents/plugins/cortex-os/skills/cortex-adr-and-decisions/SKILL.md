---
name: cortex-adr-and-decisions
description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting PROVISIONAL ADRs in docs/adr/, enforcing the hard stop before coding, and preparing human /dev/tty cortex decide and cortex adr stamp/veto/supersede commands.
---

# CORTEX-OS ADR & Architectural Decision Workflow

## 1. Pre-Decision Recall & Steelman Gate
1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.
2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.

## 2. Drafting `PROVISIONAL` ADRs Safely & Hard Stop Before Coding (`one_way_door` Gate)
- Never write to `_cortex/decisions/**` (protected by `EXIT 78`).
- Create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: "PROVISIONAL"` in YAML frontmatter. Track sealing status strictly via YAML frontmatter using `- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).` — never hardcode `- **Status:** Provisional` in body prose (`cortex adr lint` flags stale status prose and missing sections as non-blocking `[WARN]` hints).
- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-XXXX-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.

## 3. Git Lifecycle, Multi-Sig Co-Signing (`cortex_sigs`), Veto & Supersession
- **Immediate Seal (default):** Provide exact single-quoted shell commands with explicit `--uid ADR-XXXX` so SQLite UIDs match Markdown frontmatter and shell backticks/variables never expand (pass `--db <PATH>` for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` is present — unsigned `/dev/tty` never satisfies quorum when `maintainers.toml` exists, even at quorum 1):
  ```sh
  cortex decide --uid ADR-XXXX --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable
  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged
  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'
  ```
  Note: `cortex adr stamp --staged` only inspects staged ADR files and skips untracked or unstaged files.
- **Multi-Sig Co-Signing (`cortex_sigs`):** Additional maintainers co-sign an unchanged ADR by running `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>`, which preserves existing valid signatures and idempotently upserts their entry in `cortex_sigs`. Modifying the body or bound frontmatter (`path_globs`, `risk_tags`) atomically clears stale signatures.
- **Domain Veto (`cortex adr veto`):** Active, scope-eligible maintainers in an applicable policy's `veto_roles` can record a domain-separated `cortex-adr-veto-v1` veto (deny-overrides-allow):
  ```sh
  cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'
  ```
- **Supersession (`cortex adr supersede`):** Record a superseding relationship in frontmatter (`supersedes: [ADR-YYYY]`) and/or SQLite `SUPERSEDES` edges idempotently:
  ```sh
  cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md
  ```
- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex doctor` (`DOC-10`) and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.
