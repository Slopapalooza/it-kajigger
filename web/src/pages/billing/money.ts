// Money math for the billing pages. Everything is computed in integers (cents, thousandths of a unit, thousandths
// of a percent) so the live totals match the server's numeric(12,2) arithmetic exactly. Never add or multiply
// decimal amounts as floating point here.

/** Rounded integer division, halves away from zero (what PostgreSQL's round() does for numeric). */
function divRound(n: bigint, d: bigint): bigint {
  const neg = n < 0n;
  const abs = neg ? -n : n;
  let q = abs / d;
  if ((abs % d) * 2n >= d) q += 1n;
  return neg ? -q : q;
}

/**
 * Parses a decimal the user typed ("12", "12.5", "-3.250", ".5") into an integer scaled by 10^scale.
 * Returns null when the text is not a number or has more decimal places than the scale allows.
 */
export function parseScaled(text: string, scale: number): number | null {
  const s = text.trim().replace(/,/g, "");
  const m = /^(-)?(\d*)(?:\.(\d*))?$/.exec(s);
  if (!m || (!m[2] && !m[3])) return null;
  const frac = (m[3] ?? "").replace(/0+$/, "");
  if (frac.length > scale) return null;
  const digits = (m[2] || "0") + frac.padEnd(scale, "0");
  if (digits.length > 15) return null;
  const n = Number(digits);
  return m[1] ? -n : n;
}

/** Scaled integer from a number the API returned (already rounded to the scale by the server). */
export function fromNumber(n: number | string | null | undefined, scale: number): number {
  if (n === null || n === undefined || n === "") return 0;
  const v = typeof n === "number" ? n : Number(n);
  if (!isFinite(v)) return 0;
  return parseScaled(v.toFixed(scale), scale) ?? 0;
}

export const toCents = (n: number | string | null | undefined) => fromNumber(n, 2);

/** Plain decimal text for a scaled integer: scaledText(1500, 3) = "1.5", scaledText(4500, 2, 2) = "45.00". */
export function scaledText(value: number, scale: number, minDecimals = 0): string {
  const neg = value < 0;
  const digits = String(Math.abs(value)).padStart(scale + 1, "0");
  const whole = digits.slice(0, digits.length - scale);
  let frac = digits.slice(digits.length - scale).replace(/0+$/, "");
  if (frac.length < minDecimals) frac = frac.padEnd(minDecimals, "0");
  return (neg ? "-" : "") + whole + (frac ? "." + frac : "");
}

/** Cents as a plain "12.34" for inputs and request bodies. */
export const centsText = (cents: number) => scaledText(cents, 2, 2);

/** Line amount in cents: round(quantity x unit price, 2). Quantity is in thousandths. */
export function lineAmountCents(qtyMilli: number, priceCents: number): number {
  return Number(divRound(BigInt(qtyMilli) * BigInt(priceCents), 1000n));
}

/** Line tax in cents: round(amount x percent / 100, 2). The percent is in thousandths (7% = 7000). */
export function lineTaxCents(amountCents: number, percentMilli: number): number {
  return Number(divRound(BigInt(amountCents) * BigInt(percentMilli), 100000n));
}

/** Hours billed for ticket time, in thousandths: round(minutes / 60, 2), as the server does. */
export function hoursMilli(minutes: number): number {
  return Number(divRound(BigInt(Math.round(minutes)) * 100n, 60n)) * 10;
}

/**
 * Card processing fee in cents for a base amount, as the server computes it. The percentage is in basis points
 * (2.9% = 290) and the fixed part in cents.
 */
export function cardFeeCents(baseCents: number, percentBp: number, fixedCents: number): number {
  if (baseCents <= 0) return 0;
  return Number((BigInt(baseCents) * BigInt(percentBp) + 5000n) / 10000n) + fixedCents;
}

const formatters = new Map<string, Intl.NumberFormat>();

function formatter(currency: string): Intl.NumberFormat {
  const code = (currency || "usd").toUpperCase();
  let f = formatters.get(code);
  if (!f) {
    try {
      f = new Intl.NumberFormat(undefined, { style: "currency", currency: code });
    } catch {
      f = new Intl.NumberFormat(undefined, { style: "currency", currency: "USD" });
    }
    formatters.set(code, f);
  }
  return f;
}

/** "$1,234.50" from integer cents. */
export function fmtCents(cents: number, currency = "usd"): string {
  return formatter(currency).format(cents / 100);
}

/** "$1,234.50" from a decimal the API returned. */
export function fmtMoney(amount: number | string | null | undefined, currency = "usd"): string {
  return fmtCents(toCents(amount), currency);
}

/** Percent text without trailing zeros: 7 -> "7%", 8.25 -> "8.25%". */
export function fmtPercent(percent: number | string | null | undefined): string {
  return scaledText(fromNumber(percent, 3), 3) + "%";
}

/** Quantity text without trailing zeros: 8 -> "8", 1.5 -> "1.5". */
export function fmtQty(qty: number | string | null | undefined): string {
  return scaledText(fromNumber(qty, 3), 3);
}
