// Policy inheritance. This mirrors mergeConfig / hasIDs / mergeByID in server/internal/rmm/policy.go exactly:
// objects merge key by key, lists whose items all carry a non-empty string "id" merge by id (a child item
// replaces the parent's item with the same id, new ids are appended), and any other list is replaced outright.
// The server's `effective` stays the source of truth after each save; this is used for the live preview while editing.

export type Obj = Record<string, unknown>;

export const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** True when every item is an object with a non-empty string id. An empty list counts, as on the server. */
export function hasIds(list: unknown[]): boolean {
  return list.every((it) => isObj(it) && typeof it.id === "string" && it.id !== "");
}

export function mergeById(parent: unknown[], child: unknown[]): unknown[] {
  const out = [...parent];
  const index = new Map<string, number>();
  parent.forEach((it, i) => index.set((it as Obj).id as string, i));
  for (const it of child) {
    const id = (it as Obj).id as string;
    const at = index.get(id);
    if (at !== undefined) out[at] = it;
    else out.push(it);
  }
  return out;
}

/** Overlay `child` on `parent`. Neither argument is modified. */
export function mergeConfig(parent: Obj, child: Obj): Obj {
  const out: Obj = { ...parent };
  for (const [k, cv] of Object.entries(child)) {
    if (!(k in out)) {
      out[k] = cv;
      continue;
    }
    const pv = out[k];
    if (isObj(cv) && isObj(pv)) out[k] = mergeConfig(pv, cv);
    else if (Array.isArray(cv) && Array.isArray(pv) && hasIds(cv) && hasIds(pv)) out[k] = mergeById(pv, cv);
    else out[k] = cv;
  }
  return out;
}

export function getPath(obj: unknown, path: readonly string[]): unknown {
  let cur = obj;
  for (const k of path) {
    if (!isObj(cur)) return undefined;
    cur = cur[k];
  }
  return cur;
}

/** Immutable set: returns a copy of `obj` with `value` at `path`, creating objects on the way. */
export function setPath(obj: Obj, path: readonly string[], value: unknown): Obj {
  if (path.length === 0) return obj;
  const [head, ...rest] = path as [string, ...string[]];
  if (rest.length === 0) return { ...obj, [head]: value };
  const child = isObj(obj[head]) ? (obj[head] as Obj) : {};
  return { ...obj, [head]: setPath(child, rest, value) };
}

/** Immutable delete: removes the key at `path`. Parents left empty are kept (an empty object overrides nothing). */
export function deletePath(obj: Obj, path: readonly string[]): Obj {
  if (path.length === 0) return obj;
  const [head, ...rest] = path as [string, ...string[]];
  if (!(head in obj)) return obj;
  if (rest.length === 0) {
    const { [head]: _removed, ...others } = obj;
    return others;
  }
  if (!isObj(obj[head])) return obj;
  return { ...obj, [head]: deletePath(obj[head] as Obj, rest) };
}

export const clone = <T>(v: T): T => (v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T));

export type Origin = "own" | "inherited" | "overridden";
export type ListEntry<T> = { item: T; origin: Origin; /** The parent's version, when there is one. */ inherited?: T };

/**
 * The effective view of an id-keyed list (conditions, scheduled scripts, managed packages): the parent's items in
 * their order, replaced by this policy's item where the ids match, followed by this policy's own additions.
 */
export function listEntries<T extends { id: string }>(inherited: T[] | undefined, own: T[] | undefined): ListEntry<T>[] {
  const ownById = new Map((own ?? []).map((it) => [it.id, it]));
  const seen = new Set<string>();
  const out: ListEntry<T>[] = [];
  for (const p of inherited ?? []) {
    seen.add(p.id);
    const mine = ownById.get(p.id);
    out.push(mine ? { item: mine, origin: "overridden", inherited: p } : { item: p, origin: "inherited", inherited: p });
  }
  for (const it of own ?? []) {
    if (!seen.has(it.id)) out.push({ item: it, origin: "own" });
  }
  return out;
}

/** Add or replace an item in this policy's own list. */
export function upsertById<T extends { id: string }>(own: T[] | undefined, item: T): T[] {
  const list = own ?? [];
  return list.some((it) => it.id === item.id) ? list.map((it) => (it.id === item.id ? item : it)) : [...list, item];
}

export function removeById<T extends { id: string }>(own: T[] | undefined, id: string): T[] {
  return (own ?? []).filter((it) => it.id !== id);
}
