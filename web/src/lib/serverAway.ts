// Whether the server answers at all. Pages keep what they loaded last while it does not (noPage in api.ts), so the banner
// across the top says so (ServerAwayBanner in layout/SystemBanners.tsx).
import { useSyncExternalStore } from "react";

/** One request without an answer can be a hiccup, and is tried again by itself. */
const AWAY_AFTER = 2;

let missed = 0;
const listeners = new Set<() => void>();
const away = () => missed >= AWAY_AFTER;

/** Notes for each request whether the server answered it, with whatever answer. */
export function noteAnswer(answered: boolean) {
  const before = away();
  missed = answered ? 0 : missed + 1;
  if (away() !== before) listeners.forEach((tell) => tell());
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export const useServerAway = (): boolean => useSyncExternalStore(subscribe, away);
