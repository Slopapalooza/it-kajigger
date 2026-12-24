// When this page was last used. The server signs a technician out after a time without use (Settings > Sign-in), and pages
// refresh themselves, so every request says how long ago the last click, key, scroll, or movement of the mouse was.

let lastUse = Date.now();
let lastTold = Date.now();
/** Use is reported with the next request, or with one of its own when none went out for this long. */
const TELL_AFTER = 60_000;

/** Goes along with every request; the server keeps the latest use of all tabs. */
export function idleHeader(now = Date.now()): Record<string, string> {
  lastTold = now;
  return { "X-Idle-Seconds": String(Math.max(0, Math.floor((now - lastUse) / 1000))) };
}

/** Notes every use of the page, and calls tell() when the server has not heard from this page lately. */
export function watchActivity(tell: () => void): () => void {
  const used = () => {
    lastUse = Date.now();
    if (lastUse - lastTold < TELL_AFTER) return;
    lastTold = lastUse;
    tell();
  };
  const events = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;
  for (const e of events) window.addEventListener(e, used, { capture: true, passive: true });
  return () => events.forEach((e) => window.removeEventListener(e, used, { capture: true }));
}
