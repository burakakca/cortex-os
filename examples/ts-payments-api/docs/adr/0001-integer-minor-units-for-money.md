---
uid: ADR-0001
title: "Represent all monetary amounts as integer minor units (cents)"
node_type: DECISION
reversibility: one_way_door
sensitivity: public
status: accepted
date: 2026-12-28
valid_from: 2026-12-28
review_horizon_days: 180
path_globs:
  - "src/money.ts"
  - "src/ledger.ts"
  - "src/routes/charges.ts"
risk_tags:
  - payments
  - correctness
  - one_way_door
---

# ADR-0001: Represent All Monetary Amounts as Integer Minor Units (Cents)

## Context

IEEE-754 binary floating-point numbers cannot represent base-10 currency fractions such as `$0.10 + $0.20` exactly. Silent rounding drift across charges, refunds, and webhook reconciliations causes ledger imbalances that are expensive to unwind after settlement.

## Decision

- Every monetary value in `src/money.ts`, `src/ledger.ts`, and `src/routes/charges.ts` MUST be represented as a validated safe integer count of minor units (`amountCents: number`, verified with `Number.isSafeInteger` and `>= 0`) paired with an explicit 3-letter ISO 4217 currency code.
- Parsing currency strings with `parseFloat` or `Number.parseFloat` is forbidden and enforced in CI by rule `NO-FLOAT-FOR-MONEY`.

## Alternatives Considered

1. **JavaScript `number` dollars with `toFixed(2)` rounding:** Rejected — hides cumulative drift on multi-line invoices and partial refunds.
2. **External decimal library on every DTO:** Rejected — adds serialization overhead where integer minor units are native to PostgreSQL `BIGINT` and payment gateways.

## Consequences

All API payloads, ledger entries, and charge endpoints carry `amountCents` as an integer. Any new `parseFloat(...)` call in `src/**/*.ts` fails pull requests automatically with attribution to `ADR-0001`.

## Steelman Coverage

| Blind Spot | Mitigation |
| :--- | :--- |
| **Zero-decimal currencies (e.g., JPY)** | Store amounts in each currency's smallest indivisible minor unit and pair every value with its explicit `currency` code in `Money`. |
| **Safe integer overflow on large totals** | `assertMinorUnits` checks `Number.isSafeInteger` and non-negative bounds before any ledger write. |
