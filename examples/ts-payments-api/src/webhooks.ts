import type { DatabaseClient } from "./db.js";
import { markChargeSettled } from "./ledger.js";

export interface SettlementWebhookEvent {
  readonly eventId: string;
  readonly chargeId: string;
  readonly eventType: "charge.settled";
}

export async function handleSettlementWebhook(
  db: DatabaseClient,
  event: SettlementWebhookEvent,
): Promise<{ readonly applied: boolean }> {
  const eventId = event.eventId.trim();
  if (eventId.length === 0) {
    throw new RangeError("Webhook eventId must not be empty");
  }

  return db.transaction(async (tx) => {
    const inserted = await tx.execute(
      "INSERT INTO processed_webhooks (event_id, charge_id) VALUES ($1, $2) ON CONFLICT (event_id) DO NOTHING",
      [eventId, event.chargeId],
    );
    if (inserted.rowCount === 0) {
      return { applied: false };
    }
    const settled = await markChargeSettled(tx, event.chargeId);
    return { applied: settled };
  });
}
