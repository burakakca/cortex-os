---
name: cortex-adr-and-decisions
description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting PROVISIONAL ADRs in docs/adr/, and preparing human /dev/tty cortex decide and cortex adr stamp commands.
---

# CORTEX-OS ADR & Architectural Decision Workflow

## 1. Pre-Decision Recall & Steelman Gate
1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.
2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.

## 2. Drafting `PROVISIONAL` ADRs Safely
- Never write to `_cortex/decisions/**` (protected by `EXIT 78`).
- When asked to draft an ADR file, create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: "PROVISIONAL"` in YAML frontmatter.

## 3. Human `/dev/tty` Verification Handoff
- Provide the exact terminal commands for the human maintainer to seal the decision via `/dev/tty` PIN verification:
  ```sh
  cortex decide --title "<TITLE>" --body "<SUMMARY>" --reversibility one_way_door --sensitivity shareable
  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged
  ```
