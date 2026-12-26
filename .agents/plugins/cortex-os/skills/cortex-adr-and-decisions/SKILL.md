---
name: cortex-adr-and-decisions
description: Draft atomic PROVISIONAL ADRs for one_way_door decisions (steelman, depends_on, amends vs supersedes) and prepare human /dev/tty sealing & review.
---

# CORTEX-OS ADR & Architectural Decision Workflow

## 1. Draft a `PROVISIONAL` ADR (Ordered Steps)
1. **Recall & Steelman:** Call `recall_context` (active decisions, `<revoked_decisions>`, axioms), then call `cortex_steelman_challenge` (`reversibility: "one_way_door"`) before coding. Reuse its collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) or run read-only `cortex adr new-id --template standard|lightweight` for a fresh UID + starter skeleton.
2. **Write `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` (`epistemic_status: PROVISIONAL`):**
   ```markdown
   ---
   uid: ADR-YYYYMMDD-<6HEX>
   title: "<Concise Decision Title>"
   node_type: DECISION
   reversibility: one_way_door
   epistemic_status: PROVISIONAL
   sensitivity: shareable
   valid_from: YYYY-MM-DD
   review_horizon_days: 180
   path_globs:
     - "crates/<module>/**"
   risk_tags:
     - security
     - one_way_door
   # Optional: amends: [ADR-YYYY], supersedes: [ADR-YYYY], depends_on: [ADR-YYYY] (amends/depends_on mutually exclusive with supersedes per target UID), exclude_path_globs: [...], assumptions: [...], revisit_if: [...]
   ---
   ## Context
   ## Decision
   ## Alternatives Considered
   ## Consequences
   ## Steelman Coverage
   ```
   - **Never Modify Sealed `HUMAN_VERIFIED` ADRs** or write `_cortex/decisions/**` (`EXIT 78`). Draft a new `PROVISIONAL` ADR instead.
   - **Single-Axis Atomic Scope & Concise Size:** One `one_way_door` decision axis per ADR; target **`400–900` words (`<= 8 KiB` core body excluding YAML frontmatter and `## Steelman Coverage`)**. Follow the **Durable-Contract Principle**: lead `## Decision` with binding invariants, answer applicable Steelman blind spots concisely, and omit raw code dumps, volatile line numbers/file inventories, and obsolete boilerplate bullets (`Scope boundary:`, `Verification contract:`, status lines — sealing status lives solely in YAML frontmatter).
   - **Relationships & Recall Scoping:**
     - **Narrow Amendment (`amends: [ADR-YYYY]`):** Refine specific clauses while keeping the rest in force; include a `## Relationship to Prior ADRs / Amended Clauses` table (mutually exclusive with `supersedes:` for the same target).
     - **Full Supersession (`supersedes: [ADR-YYYY]`):** Use only when retiring an entire prior ADR.
     - **Directional Dependency (`depends_on: [ADR-YYYY]`):** Non-cyclic outbound 1-hop `DEPENDS_ON` edge to an active same-namespace `Decision` or `Axiom` (mutually exclusive with `supersedes:` for the same target).
     - **Globs:** `path_globs` drives `recall_context`'s `1.25x` boost and domain-RBAC scoping; `exclude_path_globs` is recall-only.
   - **Executable Enforcement (`enforces:` vs. `verified_by:`):** Rule-side `enforces: [ADR-UID]` in `.cortex/rules/*.yml` is canonical for CI enforcement and `Enforced in CI` / `Advisory` badges in `adr health` and `adr site` (keeping sealed ADRs immutable as rules evolve). Omit ADR-side `verified_by:` unless a visible non-`off` rule declares matching `enforces:` (otherwise `adr health` warns `ADR_VERIFIED_BY_MISMATCH` or `ADR_DANGLING_LINK`). See `cortex-workflow` for the full rule lifecycle.
3. **Audit & Verify (Completion Criterion Before Handoff):**
   - Call `cortex_steelman_challenge(draft_adr_path=...)` (or run the `cortex-adr-adversarial-review` MCP prompt).
   - Call read-only MCP `cortex_adr_health` (preferred in sandboxed sessions for daemon-backed DB/SCIP/conflict/lifecycle-pin checks) and run read-only `cortex adr lint docs/adr` and `cortex lint --health --json` (plus `cortex adr audit` when `_cortex/adr.lock` exists). Confirm `0` lint errors and zero broken citations or `RULE_*` / `ADR_VERIFIED_BY_MISMATCH` regressions.
4. **Hard Stop Before Coding (`one_way_door` Gate):** Present the verified draft and exact human `/dev/tty` sealing command below, then wait for explicit human approval before writing implementation code.

## 2. Human `/dev/tty` Sealing & Lifecycle Reference
Default single-step seal (stamps Markdown and syncs `$CORTEX_HOME/cortex.sqlite`; add `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` exists; pass `--no-db` strictly for stateless Git-only co-signing; pass `--allow-restamp` only when intentionally re-sealing an active ADR; never pass legacy `--db ~/.cortex/cortex.sqlite`):
```sh
git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged
git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'
```

| Task (Human `/dev/tty` Only) | Exact Command |
| :--- | :--- |
| Scaffold a draft ADR | `cortex adr new <slug> [--preset standard\|lightweight] [--title '<TITLE>'] [--sensitivity shareable\|public\|local_only]` |
| Record non-Markdown decision | `cortex decide --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable` |
| Narrow amendment provenance | `cortex adr amend ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md --reason '<REASON>'` |
| Full supersession edge | `cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md` |
| Multi-sig co-sign (`cortex_sigs`) | `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>` *(add `--no-db` for stateless PR co-signing)* |
| Domain veto (`veto_roles`) | `cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'` |
| Reaffirm reviewed ADR | `cortex adr review ADR-YYYY --reaffirm` |
| Contest / resolve ADR | `cortex adr review ADR-YYYY --contest --reason '<REASON>'` / `cortex adr review ADR-YYYY --resolve-contest --reason '<REASON>'` |
| Deprecate via lifecycle ledger | `cortex adr review ADR-YYYY --deprecate --kind superseded_by_evolution --superseded-by ADR-XXXX --reason '<REASON>'` |
| Co-sign team lifecycle entry | `cortex adr review ADR-YYYY --co-sign --signer <HANDLE> --sign-key <SSH_KEY>` |
| Pin cloned solo ledger | `cortex adr review --import-ledger` *(standalone; takes no `<UID>` or extra flags)* |
| Declare / resolve SQLite conflict | `cortex adr conflict ADR-XXXX ADR-YYYY --declare --reason '<REASON>'` / `--resolve --reason '<REASON>'` |
| Build static ADR portal | `cortex adr site [--out <DIR>] [--json]` *(stateless solo Markdown renders `UNVERIFIED_STAMP_ONLY`; active rules emit `Enforced in CI` / `Advisory` badges)* |

- **Agent-Forbidden `cortex adr` Subcommands:** `new`, `adopt`, `site`, `stamp`, `veto`, `supersede`, `amend`, `review`, `conflict`, `revoke`, `add`, `update`.
- **Deferred Seal:** Commit an unstamped `PROVISIONAL` ADR only with explicit human approval; `cortex inbox`, `cortex doctor` (`DOC-10`), and `cortex status` surface pending drafts passively.
