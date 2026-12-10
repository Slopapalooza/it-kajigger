// Recognizes well-known software by name, publisher, and Chocolatey package ID, for the small logo shown beside it.
// The rules and logos (icons.gen.ts, about 55 KB compressed) load on first use in their own chunk, so pages that
// list no software never download them. Results are memoized, so a long list costs one regex pass per distinct title.
import { useSyncExternalStore } from "react";

type Rule = { icon: string; n: RegExp | null; p: RegExp | null; c: RegExp | null };
export type BrandIcon = { title: string; color: string; path: string };
type Catalog = { rules: Rule[]; icons: Record<string, [string, string, string]> };

let catalog: Catalog | null = null;
let loading: Promise<void> | null = null;
const listeners = new Set<() => void>();
const memo = new Map<string, BrandIcon | null>();

function load() {
  loading ??= import("./icons.gen")
    .then(({ RULES, ICONS }) => {
      const re = (s: string) => (s ? new RegExp(s, "i") : null);
      catalog = { rules: RULES.map(([icon, n, p, c]) => ({ icon, n: re(n), p: re(p), c: re(c) })), icons: ICONS };
      for (const l of listeners) l();
    })
    .catch(() => {
      // A failed chunk load (say, after a redeploy) leaves the generic icon in place; the next page load retries.
    });
}

function subscribe(l: () => void) {
  listeners.add(l);
  load();
  return () => listeners.delete(l);
}

/** The rule set once loaded, or null while it loads (callers show the generic icon meanwhile). */
function useCatalog(): Catalog | null {
  return useSyncExternalStore(subscribe, () => catalog);
}

function matches(r: Rule, name: string, publisher: string, pkg: string): boolean {
  if (r.c && pkg && r.c.test(pkg)) return true;
  if (r.n) return r.n.test(name) && !(r.p && publisher && !r.p.test(publisher));
  return !!(r.p && publisher && r.p.test(publisher));
}

/** The logo for a program, or null when it is not one we recognize. */
function lookup(cat: Catalog, name: string, publisher?: string | null, packageId?: string | null): BrandIcon | null {
  const n = name.trim();
  const p = publisher?.trim() ?? "";
  const c = packageId?.trim() ?? "";
  const key = `${n}\u0000${p}\u0000${c}`;
  const hit = memo.get(key);
  if (hit !== undefined) return hit;
  const rule = cat.rules.find((r) => matches(r, n, p, c));
  const raw = rule ? cat.icons[rule.icon] : undefined;
  const out = raw ? { title: raw[0], color: raw[1], path: raw[2] } : null;
  if (memo.size > 20_000) memo.clear();
  memo.set(key, out);
  return out;
}

export function useBrandIcon(name: string, publisher?: string | null, packageId?: string | null): BrandIcon | null {
  const cat = useCatalog();
  return cat ? lookup(cat, name, publisher, packageId) : null;
}
