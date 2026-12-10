// Facts for the Renew dialog that do not need React, so `node --test` can run their tests
// (renewFacts.test.mjs). Plain syntax only: Node strips the types when it loads this file.

/** The renewal lengths the dialog offers. The server accepts 1 to 60 minutes. */
export const RENEW_MINUTES: readonly number[] = [5, 10, 15, 30, 45, 60];

/**
 * Why a renewal length cannot work, by the server's rules (issuer buildRenewal): the new deadline counts from now and
 * must not end the access earlier than its current deadline, nor run past the maximum the access may last.
 */
export type RenewBlock = "ends_earlier" | "past_maximum";
export type RenewChoice = { minutes: number; block: RenewBlock | null };

const time = (v: unknown): number | null => {
  if (typeof v !== "string" || v === "") return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
};

/**
 * Each offered length with what would refuse it. `deadline` is the lease's current deadline; `maxDeadline` the latest
 * deadline a renewal may set (the server's limit counted from when the lease started). Either may be missing or
 * unreadable: that check is then left to the server, whose refusal the dialog shows.
 */
export function renewChoices(nowMs: number, deadline: unknown, maxDeadline: unknown, minutes: readonly number[] = RENEW_MINUTES): RenewChoice[] {
  const dl = time(deadline);
  const max = time(maxDeadline);
  return minutes.map((m) => {
    const end = nowMs + m * 60_000;
    if (dl !== null && end < dl) return { minutes: m, block: "ends_earlier" };
    if (max !== null && end > max) return { minutes: m, block: "past_maximum" };
    return { minutes: m, block: null };
  });
}

/**
 * What a refused renewal's server message says, without its "renewal refused:" lead, clipped and ending in a period;
 * null when it says nothing. It follows "The renewal was refused: ", so it keeps the server's lowercase start.
 */
export function refusalReason(message: unknown, max = 300): string | null {
  if (typeof message !== "string") return null;
  let s = message.trim().replace(/^renewal refused:\s*/i, "").trim();
  if (!s) return null;
  if (s.length > max) s = s.slice(0, max).trimEnd() + ` [shortened: ${message.trim().length} characters in full]`;
  return /[.!?]$/.test(s) ? s : s + ".";
}

const fits = (choices: readonly RenewChoice[]) => choices.filter((c) => !c.block).map((c) => c.minutes);

/** The length the dialog starts on: 15 minutes if it fits, else the longest shorter one, else the shortest that fits. */
export function initialPick(choices: readonly RenewChoice[], preferred = 15): number | null {
  const ok = fits(choices);
  if (ok.includes(preferred)) return preferred;
  return ok.filter((m) => m < preferred).at(-1) ?? ok.find((m) => m > preferred) ?? null;
}

/**
 * The pick once time has moved on: kept while it fits, else the longest shorter length that fits, else none. Never a
 * longer one, so a click as the label changes never renews for longer than the technician picked.
 */
export function keepPick(choices: readonly RenewChoice[], picked: number | null): number | null {
  if (picked === null) return null;
  const ok = fits(choices);
  if (ok.includes(picked)) return picked;
  return ok.filter((m) => m < picked).at(-1) ?? null;
}

/**
 * When no length fits, the one still offered: the page's reading of the times may be off, and the server decides. The
 * longest when every length ends too early, otherwise the shortest: the one nearest to fitting.
 */
export function fallbackMinutes(choices: readonly RenewChoice[]): number | null {
  if (choices.length === 0 || choices.some((c) => !c.block)) return null;
  return choices.every((c) => c.block === "ends_earlier") ? choices.at(-1)!.minutes : choices[0]!.minutes;
}
