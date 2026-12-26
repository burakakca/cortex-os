---
name: cortex-adr-and-decisions
description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting atomic PROVISIONAL ADRs in docs/adr/ without modifying sealed HUMAN_VERIFIED ADRs, distinguishing narrow amendment from full supersession, and preparing human /dev/tty cortex decide and cortex adr stamp/veto/supersede/amend/review/conflict commands.
---

# CORTEX-OS ADR & Architectural Decision Workflow

## 1. Pre-Decision Recall & Steelman Gate
1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.
2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST, address every applicable returned blind spot concisely (marking non-applicable generic rubric slots N/A in one clause rather than inflating ADR prose; evaluating both active invariants and any overdue, contested, or drifted precedents), and reuse its collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) when drafting a new ADR.
3. After drafting a `PROVISIONAL` ADR under `docs/adr/<leaf>.md`, pass `draft_adr_path` to `cortex_steelman_challenge` (or invoke the `cortex-adr-adversarial-review` MCP prompt in an unprimed review pass) to audit declared `amends:`/`supersedes:` targets, protected-path globs, unit conflicts, and lint hygiene before human `/dev/tty` sealing.

## 2. Sealed-ADR Immutability, Atomic Scope & Durable-Contract Hygiene
- **Never Modify Sealed `HUMAN_VERIFIED` ADRs:** Already-sealed ADRs (`epistemic_status: HUMAN_VERIFIED` with `stamped_blake3` / `cortex_sig`) are append-only historical records. Never edit a sealed ADR's body or bound frontmatter (`path_globs`, `risk_tags`) to "update" it; draft a new `PROVISIONAL` ADR (`docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md`) instead.
- **Collision-Safe ADR Identity (`ADR-YYYYMMDD-<6HEX>`):** For new ADRs, use `suggested_adr_uid` returned by `cortex_steelman_challenge` or run read-only `cortex adr new-id` so parallel branches and `git worktree`s never collide on sequential numbers. Existing `ADR-XXXX` UIDs remain valid indefinitely.
- **Single-Axis Atomic Scope (`one_way_door` Only):** Scope each ADR to one irreversible (`one_way_door`) decision axis. Never bundle unrelated features, multiple release themes, or reversible (`two_way_door`) tweaks into an umbrella ADR.
- **Explicit `path_globs`, `risk_tags` & Optional Epistemic Metadata:** Declare targeted `path_globs` in YAML frontmatter (enabling `recall_context`'s `1.25x` path-scope boost and domain-RBAC scoping) alongside accurate `risk_tags` (e.g., `security`, `governance`, `one_way_door`). Optional signed frontmatter fields include `amends: [ADR-YYYY]`, `assumptions: [...]`, `revisit_if: [...]`, `exclude_path_globs: [...]` (strictly recall-only; never narrows RBAC), and `verified_by: [<rule_id>]`.
- **Durable-Contract Principle:** Write ADRs as timeless, repo-agnostic architectural contracts. Omit volatile source line numbers, scratch/plan/board/dogfood IDs, implementation task checklists, and one-off sealing shell commands from ADR body prose.
- **Concise Decision-Contract Target (`400–900` Words, `<= 8 KiB` Body):** Keep ADR bodies (excluding YAML frontmatter and `## Steelman Coverage`) to ~`400–900` words (`<= 8 KiB`) in crisp MADR structure (`## Context`, `## Decision`, `## Consequences`, `## Alternatives Considered` with brief Pros/Cons, and `## Steelman Coverage` answering only applicable blind spots). Lead `## Decision` with the binding architectural contract so recall surfaces it immediately; omit `Scope boundary:` / `Verification contract:` boilerplate bullets, internal helper/module inventories, and raw source code snippets (keep deep design-doc prose in `docs/`).
- **Never Write `_cortex/decisions/**`:** Protected by `EXIT 78`. Create `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` with `epistemic_status: "PROVISIONAL"` in YAML frontmatter. Track sealing status strictly via YAML frontmatter using `- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).` — never hardcode `- **Status:** Provisional` in body prose (`cortex adr lint` flags stale status prose and missing sections as non-blocking `[WARN]` hints).
- **Agent-Callable Read-Only Verification:** Agents can call read-only MCP `cortex_adr_health` (preferred in sandboxed sessions for full daemon-backed SQLite sync, fresh SCIP symbol drift, active `CONFLICTS_WITH`, and verified solo lifecycle pin checks when `$CORTEX_HOME` is sandbox-restricted; degrades cleanly to zero-DB offline checks when `cortex serve` is offline) and run unified read-only `cortex lint --health --json` (or `cortex lint --only adr,health`), `cortex adr new-id` (or `cortex adr new-id --json` to mint a collision-safe UID), `cortex adr lint docs/adr` (to verify frontmatter schema, durable-contract hygiene, and Trojan-Source safety), `cortex adr health` (or `cortex adr health --json` / `--strict` to detect dead `path_globs`, broken file/symbol citations, review-horizon/churn staleness, sync drift, contested/invalid lifecycle ledger state, active `CONFLICTS_WITH` edges, and decision unit conflicts), and `cortex adr audit` (when `_cortex/adr.lock` exists) before stopping for human `/dev/tty` sealing. Mutating `cortex adr stamp|veto|supersede|amend|review|conflict|revoke|add|update` remain human `/dev/tty`-only.
- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.

## 3. Full Supersession vs. Narrow Amendment
- **Narrow Amendment (Refining Specific Clauses):** When modifying or narrowing specific clauses of prior ADR(s) while keeping the rest of those ADR(s) in force, **omit** `supersedes:` in YAML frontmatter, declare `amends: [ADR-YYYY]` (non-deprecating provenance surfaced via `amended_by` in recall; mutually exclusive with `supersedes:`), include a `## Relationship to Prior ADRs / Amended Clauses` table mapping each amended clause vs. clauses remaining in force, and list targeted `path_globs` so `recall_context` boosts the amending ADR. Humans can also record or update amendment provenance via `/dev/tty`:
  ```sh
  cortex adr amend ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md --reason '<REASON>'
  ```
- **Full Supersession (`cortex adr supersede`):** Set `supersedes: [ADR-YYYY]` in frontmatter and record SQLite `SUPERSEDES` edges **ONLY** when retiring/replacing the entire prior ADR (prefer `cortex adr review ADR-YYYY --deprecate` to deprecate an obsolete ADR durably via the signed lifecycle ledger):
  ```sh
  cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md
  ```

## 4. Git Lifecycle, Multi-Sig Co-Signing (`cortex_sigs`) & Veto
- **Immediate Seal (default):** Recommend single-step stamping via `cortex adr stamp --staged` (stamps Markdown frontmatter AND syncs `$CORTEX_HOME/cortex.sqlite` / `~/.cortex/cortex.sqlite` in one command after `/dev/tty` Pre-Seal Review Card + PIN; pass `--db <PATH>` only for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` is present — unsigned `/dev/tty` never satisfies quorum when `maintainers.toml` exists, even at quorum 1):
  ```sh
  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged
  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'
  ```
  Note: `cortex adr stamp --staged` only inspects staged ADR files, skips untracked/unstaged files, and fails closed (`ADR_UID_COLLISION:`) if a modified draft collides with an existing sealed or revoked UID (human operators pass `--allow-restamp` only when intentionally re-sealing an active `HUMAN_VERIFIED` ADR). Pass `--no-db` strictly for stateless Git-only co-signing without a local SQLite database (`StatelessZeroDb`, `0` SQLite opens; requires `--signer` + `--sign-key` in team repos and skips online daemon sync until synced without `--no-db`). Reserve `cortex decide --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable` (single-quoted so shell backticks/variables never expand) for non-Markdown decisions.
- **Multi-Sig Co-Signing (`cortex_sigs`):** Additional maintainers co-sign an unchanged ADR by running `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>` (or add `--no-db` for stateless Git-only PR co-signing without a local DB), which preserves existing valid signatures and idempotently upserts their entry in `cortex_sigs`. Modifying the body or bound frontmatter (`path_globs`, `risk_tags`) atomically clears stale signatures.
- **Domain Veto (`cortex adr veto`):** Active, scope-eligible maintainers in an applicable policy's `veto_roles` can record a domain-separated `cortex-adr-veto-v1` veto (deny-overrides-allow):
  ```sh
  cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'
  ```
- **Signed Lifecycle Review Ledger (`_cortex/adr_lifecycle.json`, Human `/dev/tty` Only):** To reaffirm a reviewed ADR, contest/resolve a disputed ADR, deprecate an obsolete ADR durably across fresh clones without editing its sealed Markdown file, co-sign a pending team transition, or pin a cloned solo repo ledger, provide the exact human `/dev/tty` handoff command:
  ```sh
  cortex adr review ADR-XXXX --reaffirm
  cortex adr review ADR-XXXX --contest --reason '<REASON>'
  cortex adr review ADR-XXXX --resolve-contest --reason '<REASON>'
  cortex adr review ADR-XXXX --deprecate --kind superseded_by_evolution --superseded-by ADR-YYYY --reason '<REASON>'
  cortex adr review ADR-XXXX --co-sign --signer <HANDLE> --sign-key <SSH_KEY>
  cortex adr review --import-ledger
  ```
- **Operational Conflict Graph (`cortex adr conflict`, Human `/dev/tty` Only):** To declare or resolve a symmetric SQLite-local `CONFLICTS_WITH` link between two active `HUMAN_VERIFIED` Decision ADRs (surfaced via bounded 1-hop recall, `conflicts_with` tags, Steelman/Socratic prompts, `adr health`, and `adr site`; for team-wide Git-tracked multi-sig disputes use `cortex adr review --contest`), provide the exact human `/dev/tty` handoff command:
  ```sh
  cortex adr conflict ADR-XXXX ADR-YYYY --declare --reason '<REASON>'
  cortex adr conflict ADR-XXXX ADR-YYYY --resolve --reason '<REASON>'
  ```
- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex inbox`, `cortex doctor` (`DOC-10`), and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.
