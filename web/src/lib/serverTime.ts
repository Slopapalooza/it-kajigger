// The server's clock as the page reads it. Deadlines come from the server, and a browser clock a few minutes off would
// otherwise misjudge them. Every API response carries a Date header (API responses are never cached: no-store), so
// each one updates the offset. The header counts whole seconds, so the reading is good to about a second.

let offsetMs: number | null = null;

/** Notes a response's Date header. `sentAt` and `receivedAt` are the browser's times around the request. */
export function noteServerTime(res: Response, sentAt: number, receivedAt: number) {
  const header = res.headers.get("Date");
  const t = header ? Date.parse(header) : NaN;
  if (!Number.isFinite(t)) return;
  // The header truncates to the second (+500 ms centers it); the server wrote it about halfway through the round trip.
  offsetMs = t + 500 - (sentAt + receivedAt) / 2;
}

/** Now on the server's clock; the browser's own when no response has said yet. */
export const serverNow = (): number => Date.now() + (offsetMs ?? 0);
