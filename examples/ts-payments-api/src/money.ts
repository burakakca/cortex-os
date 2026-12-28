export type CurrencyCode = "USD" | "EUR" | "GBP" | "JPY";

export interface Money {
  readonly amountCents: number;
  readonly currency: CurrencyCode;
}

const VALID_CURRENCIES: ReadonlySet<string> = new Set(["USD", "EUR", "GBP", "JPY"]);

export function assertCurrency(raw: string): CurrencyCode {
  const normalized = raw.trim().toUpperCase();
  if (!VALID_CURRENCIES.has(normalized)) {
    throw new RangeError(`Unsupported currency code: ${raw}`);
  }
  return normalized as CurrencyCode;
}

export function createMoney(amountCents: number, currency: string): Money {
  if (!Number.isSafeInteger(amountCents) || amountCents < 0) {
    throw new RangeError("amountCents must be a non-negative safe integer");
  }
  return {
    amountCents,
    currency: assertCurrency(currency),
  };
}

export function addMoney(left: Money, right: Money): Money {
  if (left.currency !== right.currency) {
    throw new RangeError(`Currency mismatch: ${left.currency} vs ${right.currency}`);
  }
  return createMoney(left.amountCents + right.amountCents, left.currency);
}

export function formatMoney(money: Money): string {
  if (money.currency === "JPY") {
    return `${money.currency} ${money.amountCents}`;
  }
  const major = Math.trunc(money.amountCents / 100);
  const minor = String(money.amountCents % 100).padStart(2, "0");
  return `${money.currency} ${major}.${minor}`;
}
