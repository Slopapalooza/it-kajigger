// Where the dashboard's cards go. A layout is a list of cards, each with its column and width; there is no row, because
// a card's height follows its content. Cards are placed in the order of the list, each as high as the cards above it in
// its columns allow. So a card that grows pushes down what is below it, and no gap is left where one was removed.
//
// The server checks the default layouts an administrator saves (core/dashboard_cards.go): change COLS there too.

export const COLS = 15;
/** The gap between cards, in pixels. */
export const GAP = 16;
/** Every card is a whole number of steps high, the gap below it included. So edges meet wherever cards are placed. */
export const STEP = 64;
export const MIN_STEPS = 2;
export const MAX_STEPS = 20;
/** The height of a card of so many steps, and the steps a card needs for so many pixels. */
export const stepsHigh = (steps: number) => steps * STEP - GAP;
export const stepsFor = (px: number) => Math.ceil((px + GAP) / STEP);

/** `h` is a chosen height in steps; without it the card has the steps its content needs. `opts` are the card's own settings. */
export type CardPlace = { id: string; x: number; w: number; h?: number; opts?: Record<string, number> };
export type Box = { id: string; top: number; height: number };
/** The smallest width of a card, in columns, or undefined for a card this version does not have. */
export type MinWidth = (id: string) => number | undefined;

const clamp = (n: number, min: number, max: number) => Math.min(max, Math.max(min, n));

const overlap = (a: CardPlace, b: CardPlace) => a.x < b.x + b.w && b.x < a.x + a.w;

/** Works out every card's top. A card of height 0 (nothing to show) takes no space and no gap. */
export function place(cards: CardPlace[], heightOf: (id: string) => number, gap: number): { boxes: Box[]; height: number } {
  const boxes: Box[] = [];
  let bottom = 0;
  cards.forEach((c, i) => {
    let top = 0;
    for (let j = 0; j < i; j++) {
      const b = boxes[j]!;
      if (b.height > 0 && overlap(c, cards[j]!)) top = Math.max(top, b.top + b.height + gap);
    }
    const height = heightOf(c.id);
    boxes.push({ id: c.id, top, height });
    if (height > 0) bottom = Math.max(bottom, top + height);
  });
  return { boxes, height: bottom };
}

/** The same places listed top to bottom, left to right: the order for the keyboard, screen readers, and phones. */
export function inReadingOrder(cards: CardPlace[], heightOf: (id: string) => number, gap: number): CardPlace[] {
  const { boxes } = place(cards, heightOf, gap);
  return cards.map((c, i) => ({ c, i, top: boxes[i]!.top })).sort((a, b) => a.top - b.top || a.c.x - b.c.x || a.i - b.i).map((e) => e.c);
}

/** Every place in the order the card can have at column `x`, with the top it would get there. */
function candidates(cards: CardPlace[], id: string, x: number, heightOf: (id: string) => number, gap: number) {
  const from = cards.findIndex((c) => c.id === id);
  const card = { ...cards[from]!, x: clamp(x, 0, COLS - cards[from]!.w) };
  const others = cards.filter((c) => c.id !== id);
  return Array.from({ length: others.length + 1 }, (_, i) => {
    const next = [...others.slice(0, i), card, ...others.slice(i)];
    return { next, top: place(next, heightOf, gap).boxes[i]!.top, moved: Math.abs(i - from) };
  });
}

/** Moves a card to column `x` and to the free place nearest to `top` pixels. */
export function moveTo(cards: CardPlace[], id: string, x: number, top: number, heightOf: (id: string) => number, gap: number): CardPlace[] {
  if (!cards.some((c) => c.id === id)) return cards;
  const best = candidates(cards, id, x, heightOf, gap).reduce((a, b) => {
    const d = Math.abs(b.top - top) - Math.abs(a.top - top);
    return d < 0 || (d === 0 && b.moved < a.moved) ? b : a;
  });
  return inReadingOrder(best.next, heightOf, gap);
}

/** Moves a card one place with the keyboard: a column left or right, or past the next card above or below. */
export function nudge(cards: CardPlace[], id: string, dir: "left" | "right" | "up" | "down", heightOf: (id: string) => number, gap: number): CardPlace[] {
  const i = cards.findIndex((c) => c.id === id);
  if (i < 0) return cards;
  const c = cards[i]!;
  const { top } = place(cards, heightOf, gap).boxes[i]!;
  if (dir === "left" || dir === "right") return moveTo(cards, id, c.x + (dir === "left" ? -1 : 1), top, heightOf, gap);
  const tops = candidates(cards, id, c.x, heightOf, gap).map((k) => k.top).filter((t) => (dir === "up" ? t < top : t > top));
  return tops.length ? moveTo(cards, id, c.x, dir === "up" ? Math.max(...tops) : Math.min(...tops), heightOf, gap) : cards;
}

/** Moves a card one place in the list: arranging on a phone, where the cards are one column. */
export function shift(cards: CardPlace[], id: string, by: -1 | 1): CardPlace[] {
  const i = cards.findIndex((c) => c.id === id);
  const j = i + by;
  if (i < 0 || j < 0 || j >= cards.length) return cards;
  const next = [...cards];
  [next[i], next[j]] = [next[j]!, next[i]!];
  return next;
}

/** Changes a card's left or right edge, and its height (null = as its content needs). */
export function resize(cards: CardPlace[], id: string, to: { left?: number; right?: number; h?: number | null }, minWidth: MinWidth): CardPlace[] {
  return cards.map((c) => {
    if (c.id !== id) return c;
    const min = minWidth(id) ?? 1;
    let { x, w } = c;
    if (to.left !== undefined) {
      const left = clamp(to.left, 0, x + w - min);
      w += x - left;
      x = left;
    }
    if (to.right !== undefined) w = clamp(to.right - x, min, COLS - x);
    const next: CardPlace = { ...c, x, w };
    if (to.h === null) delete next.h;
    else if (to.h !== undefined) next.h = clamp(Math.round(to.h), MIN_STEPS, MAX_STEPS);
    return next;
  });
}

/** Adds a card where it ends up highest, so it lands in a gap when there is one that fits. */
export function add(cards: CardPlace[], card: { id: string; w: number }, heightOf: (id: string) => number, gap: number): CardPlace[] {
  if (cards.some((c) => c.id === card.id)) return cards;
  let best: { next: CardPlace[]; top: number } | undefined;
  for (let x = 0; x + card.w <= COLS; x++) {
    const next = [...cards, { id: card.id, x, w: card.w }];
    const { top } = place(next, heightOf, gap).boxes[cards.length]!;
    if (!best || top < best.top) best = { next, top };
  }
  return best ? best.next : cards;
}

/**
 * A stored layout as this version can use it, or null when it is not one. Cards this version does not know are dropped,
 * a card listed twice counts once, and places outside the grid are brought back in.
 */
export function clean(raw: unknown, minWidth: MinWidth): CardPlace[] | null {
  const list = (raw as { cards?: unknown } | null | undefined)?.cards;
  if (!Array.isArray(list)) return null;
  const seen = new Set<string>();
  const int = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.round(v) : undefined);
  const out: CardPlace[] = [];
  for (const c of list as Record<string, unknown>[]) {
    const min = c && typeof c.id === "string" ? minWidth(c.id) : undefined;
    if (min === undefined || seen.has(c.id as string)) continue;
    seen.add(c.id as string);
    const w = clamp(int(c.w) ?? min, min, COLS);
    const card: CardPlace = { id: c.id as string, x: clamp(int(c.x) ?? 0, 0, COLS - w), w };
    const h = int(c.h);
    if (h !== undefined) card.h = clamp(h, MIN_STEPS, MAX_STEPS);
    if (c.opts && typeof c.opts === "object") {
      const opts = Object.entries(c.opts).filter(([, v]) => int(v) !== undefined).slice(0, 5);
      if (opts.length) card.opts = Object.fromEntries(opts.map(([k, v]) => [k, int(v)!]));
    }
    out.push(card);
  }
  return out;
}

/**
 * Puts back the cards a technician's role hides at the moment, each after the card it followed. They are in the stored
 * layout but not on the page, and return with the permission.
 */
export function keepHidden(cards: CardPlace[], stored: CardPlace[], hidden: (id: string) => boolean): CardPlace[] {
  const out = [...cards];
  let after: string | undefined;
  for (const c of stored) {
    const at = out.findIndex((o) => o.id === c.id);
    if (at < 0) {
      if (!hidden(c.id)) continue;
      out.splice(after === undefined ? 0 : out.findIndex((o) => o.id === after) + 1, 0, c);
    }
    after = c.id;
  }
  return out;
}

/** Whether two layouts put the same cards in the same places. */
export function same(a: CardPlace[], b: CardPlace[]): boolean {
  const key = (c: CardPlace) => JSON.stringify([c.id, c.x, c.w, c.h ?? null, Object.entries(c.opts ?? {}).sort()]);
  return a.length === b.length && a.every((c, i) => key(c) === key(b[i]!));
}
