import type { DatabaseClient } from "./db.js";
import type { Money } from "./money.js";

export interface IdempotencyRecord {
  readonly key: string;
  readonly fingerprint: string;
  readonly chargeId: string;
}

export function assertIdempotencyKey(raw: string | undefined): string {
  const key = (raw ?? "").trim();
  if (key.length < 8 || key.length > 128) {
    throw new RangeError("Idempotency-Key header must be 8..128 characters");
  }
  return key;
}

export function computeChargeFingerprint(customerId: string, money: Money): string {
  return `${customerId.trim()}|${money.currency}|${money.amountCents}`;
}

export async function findIdempotencyRecord(
  db: DatabaseClient,
  key: string,
): Promise<IdempotencyRecord | null> {
  const res = await db.query<IdempotencyRecord>(
    "SELECT idempotency_key AS key, request_fingerprint AS fingerprint, charge_id AS chargeId FROM idempotency_keys WHERE idempotency_key = $1",
    [key],
  );
  return res.rows[0] ?? null;
}

export async function saveIdempotencyRecord(
  db: DatabaseClient,
  record: IdempotencyRecord,
): Promise<void> {
  await db.execute(
    "INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, charge_id) VALUES ($1, $2, $3)",
    [record.key, record.fingerprint, record.chargeId],
  );
}
