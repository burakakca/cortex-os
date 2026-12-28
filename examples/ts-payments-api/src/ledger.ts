import type { DatabaseClient } from "./db.js";
import { createMoney, type Money } from "./money.js";

export interface LedgerEntry {
  readonly id: string;
  readonly customerId: string;
  readonly money: Money;
  readonly status: "pending" | "settled" | "refunded";
}

interface LedgerRow {
  readonly id: string;
  readonly customer_id: string;
  readonly amount_cents: number;
  readonly currency: string;
  readonly status: "pending" | "settled" | "refunded";
}

export async function recordChargeEntry(
  db: DatabaseClient,
  entry: LedgerEntry,
): Promise<void> {
  await db.execute(
    "INSERT INTO ledger_entries (id, customer_id, amount_cents, currency, status) VALUES ($1, $2, $3, $4, $5)",
    [
      entry.id,
      entry.customerId,
      entry.money.amountCents,
      entry.money.currency,
      entry.status,
    ],
  );
}

export async function getChargeEntry(
  db: DatabaseClient,
  chargeId: string,
): Promise<LedgerEntry | null> {
  const res = await db.query<LedgerRow>(
    "SELECT id, customer_id, amount_cents, currency, status FROM ledger_entries WHERE id = $1",
    [chargeId],
  );
  const row = res.rows[0];
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    customerId: row.customer_id,
    money: createMoney(row.amount_cents, row.currency),
    status: row.status,
  };
}

export async function markChargeSettled(
  db: DatabaseClient,
  chargeId: string,
): Promise<boolean> {
  const res = await db.execute(
    "UPDATE ledger_entries SET status = $1 WHERE id = $2 AND status = $3",
    ["settled", chargeId, "pending"],
  );
  return res.rowCount > 0;
}
