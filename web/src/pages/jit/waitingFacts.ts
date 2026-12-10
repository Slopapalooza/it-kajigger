// Facts for the waiting-request toast that do not need React, so `node --test` can run their tests
// (waitingFacts.test.mjs). Plain syntax only: Node strips the types when it loads this file.

/** A request row as the waiting toast reads it. */
export type WaitingRow = { id: unknown; state?: unknown; kind?: unknown; needs_security?: unknown; approve_needs_security?: unknown };

/** Request kinds the queue can only deny: Technician Mode is started or confirmed from the device page. */
const DENY_ONLY_KINDS: readonly unknown[] = ["techmode", "techmode_launch"];

/**
 * Whether this technician can approve the waiting request (the server's checks in decideRequest): not a Technician
 * Mode request, and one that needs security review, or whose prompt's command line is cut or redacted for technicians
 * without it (`approve_needs_security`, from WS1; missing reads as false), needs jit.security.
 */
export const approvableBy = (row: WaitingRow, canSecurity: boolean) =>
  row.state === "awaiting_approval" && Number.isSafeInteger(row.id) && !DENY_ONLY_KINDS.includes(row.kind) &&
  ((row.needs_security !== true && row.approve_needs_security !== true) || canSecurity);

/**
 * Which rows are newly waiting. `seen` is null on the first answer: everything already waiting then counts as seen (the
 * sidebar badge shows it), so a page load or a reload never announces the backlog. Returns the new rows and the ids
 * now seen; a request toasts once, even if it leaves the list and comes back.
 */
export function newlyWaiting<T extends WaitingRow>(rows: readonly T[], seen: ReadonlySet<number> | null, canSecurity: boolean, keep = 500) {
  const waiting = rows.filter((r) => approvableBy(r, canSecurity));
  const ids = waiting.map((r) => r.id as number);
  if (seen === null) return { fresh: [] as T[], seen: new Set(ids) };
  const fresh = waiting.filter((r) => !seen.has(r.id as number));
  const next = [...seen, ...fresh.map((r) => r.id as number)];
  return { fresh, seen: new Set(next.slice(-keep)) };
}

/** Where toasted ids are kept: localStorage in the page, or null when the page cannot reach it. */
export type ClaimStore = { getItem(key: string): string | null; setItem(key: string, value: string): void } | null;
/** The browser's Web Locks, or undefined: they exist only in secure contexts (https, localhost), not on plain http. */
export type ClaimLocks = { request(name: string, callback: () => Set<number>): Promise<Set<number>> } | null | undefined;

/**
 * The ids this tab shows a toast for: another tab of the same technician may have shown one already. Toasted ids are
 * kept in the store (ids only, the last `keep`), read and written under a Web Lock so two tabs polling at the same
 * moment cannot both claim one. Without locks (a portal on plain http) the read and write are back to back, so two
 * tabs can rarely both toast; without a usable store every tab shows them. It never throws.
 */
export async function claimIds(key: string, ids: readonly number[], store: ClaimStore, locks: ClaimLocks, keep = 200): Promise<Set<number>> {
  const take = () => {
    try {
      if (!store) return new Set(ids);
      const raw: unknown = JSON.parse(store.getItem(key) ?? "[]");
      const stored = Array.isArray(raw) ? raw.filter((x): x is number => Number.isSafeInteger(x)) : [];
      const mine = ids.filter((id) => !stored.includes(id));
      store.setItem(key, JSON.stringify([...stored, ...mine].slice(-keep)));
      return new Set(mine);
    } catch {
      return new Set(ids); // the store is unreadable or full: show them
    }
  };
  if (locks && typeof locks.request === "function") {
    try {
      return await locks.request(key, take);
    } catch {
      /* the lock failed: claim without it */
    }
  }
  return take();
}
