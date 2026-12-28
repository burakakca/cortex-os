---
uid: ADR-0003
title: "Require idempotency keys on all charge write operations"
node_type: DECISION
reversibility: one_way_door
sensitivity: public
status: accepted
date: 2026-12-28
valid_from: 2026-12-28
review_horizon_days: 180
depends_on:
  - ADR-0001
path_globs:
  - "src/idempotency.ts"
  - "src/routes/charges.ts"
  - "src/webhooks.ts"
risk_tags:
  - payments
  - reliability
  - one_way_door
---

# ADR-0003: Require Idempotency Keys on All Charge Write Operations

## Context

Mobile clients, reverse proxies, and webhook providers retry timed-out HTTP requests automatically. Without durable idempotency tracking, retries can double-charge customers or record duplicate settlement entries.

## Decision

- Every charge creation request in `src/routes/charges.ts` MUST supply a non-empty `Idempotency-Key` header validated by `src/idempotency.ts`.
- Idempotency records store the request payload fingerprint (using canonical integer `amountCents` from `ADR-0001`) alongside the created charge ID inside the same database transaction as the ledger insert; conflicting payloads reusing an existing key MUST fail with a deterministic conflict error.
- Incoming settlement notifications in `src/webhooks.ts` MUST deduplicate on the provider event ID before mutating ledger state.

## Alternatives Considered

1. **In-memory TTL cache for deduplication:** Rejected — loses state across restarts and multi-replica deployments.
2. **Best-effort client-side retry suppression:** Rejected — cannot prevent duplicate charges caused by network timeouts after server commit.

## Consequences

Retries return the original charge result safely without creating duplicate ledger rows, while payload mismatches on reused keys fail loudly instead of silently returning stale amounts.

## Steelman Coverage

| Blind Spot | Mitigation |
| :--- | :--- |
| **Key reuse with a different amount or currency** | `computeChargeFingerprint` hashes customer ID, currency, and integer `amountCents` (`ADR-0001`) and rejects mismatches. |
| **Concurrent duplicate requests racing before commit** | Enforce a `UNIQUE (idempotency_key)` constraint at the database layer in `src/idempotency.ts`. |
