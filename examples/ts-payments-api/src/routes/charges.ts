import type { DatabaseClient } from "../db.js";
import {
  assertIdempotencyKey,
  computeChargeFingerprint,
  findIdempotencyRecord,
  saveIdempotencyRecord,
} from "../idempotency.js";
import { getChargeEntry, recordChargeEntry, type LedgerEntry } from "../ledger.js";
import { createMoney } from "../money.js";

export interface CreateChargeRequest {
  readonly customerId: string;
  readonly amountCents: number;
  readonly currency: string;
  readonly idempotencyKey: string | undefined;
}

export interface CreateChargeResponse {
  readonly charge: LedgerEntry;
  readonly replayed: boolean;
}

export async function createChargeHandler(
  db: DatabaseClient,
  req: CreateChargeRequest,
  generateChargeId: () => string,
): Promise<CreateChargeResponse> {
  const key = assertIdempotencyKey(req.idempotencyKey);
  const customerId = req.customerId.trim();
  if (customerId.length === 0) {
    throw new RangeError("customerId must not be empty");
  }
  const money = createMoney(req.amountCents, req.currency);
  const fingerprint = computeChargeFingerprint(customerId, money);

  return db.transaction(async (tx) => {
    const existing = await findIdempotencyRecord(tx, key);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        throw new Error(`Idempotency-Key conflict for key ${key}`);
      }
      const prior = await getChargeEntry(tx, existing.chargeId);
      if (!prior) {
        throw new Error(`Referenced charge ${existing.chargeId} not found`);
      }
      return { charge: prior, replayed: true };
    }

    const charge: LedgerEntry = {
      id: generateChargeId(),
      customerId,
      money,
      status: "pending",
    };
    await recordChargeEntry(tx, charge);
    await saveIdempotencyRecord(tx, { key, fingerprint, chargeId: charge.id });
    return { charge, replayed: false };
  });
}
