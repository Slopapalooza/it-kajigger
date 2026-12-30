// Tests for dashboardLayout.ts. Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { add, clean, COLS, keepHidden, moveTo, nudge, place, resize, same, shift, STEP, stepsFor, stepsHigh, GAP as REAL_GAP } from "./dashboardLayout.ts";

const GAP = 10;
const at = (cards, heights) => Object.fromEntries(place(cards, (id) => heights[id] ?? 100, GAP).boxes.map((b) => [b.id, b.top]));
const h = (heights = {}) => (id) => heights[id] ?? 100;
// Two columns: a over b on the left, c over d on the right.
const two = [{ id: "a", x: 0, w: 10 }, { id: "b", x: 0, w: 10 }, { id: "c", x: 10, w: 5 }, { id: "d", x: 10, w: 5 }];
const ids = (cards) => cards.map((c) => c.id).join("");

test("columns flow on their own, and a card that grows pushes down only what is below it", () => {
  assert.deepEqual(at(two, {}), { a: 0, b: 110, c: 0, d: 110 });
  assert.deepEqual(at(two, { a: 300 }), { a: 0, b: 310, c: 0, d: 110 });
  assert.equal(place(two, h({ a: 300 }), GAP).height, 410);
  assert.equal(place([], h(), GAP).height, 0);
});

test("every height is a whole number of steps, so cards of the same steps in any split end on one line", () => {
  for (const px of [1, 48, 49, 112, 113, 450]) {
    const high = stepsHigh(stepsFor(px));
    assert.ok(high >= px && high - px < STEP, `${px}`);
    assert.equal((high + REAL_GAP) % STEP, 0);
  }
  // A number tile is two steps.
  assert.equal(stepsHigh(2), 112);
  // Five steps beside two and three.
  const cards = [{ id: "a", x: 0, w: 10 }, { id: "b", x: 10, w: 5 }, { id: "c", x: 10, w: 5 }];
  const { boxes } = place(cards, (id) => stepsHigh({ a: 5, b: 2, c: 3 }[id]), REAL_GAP);
  assert.equal(boxes[0].top + boxes[0].height, boxes[2].top + boxes[2].height);
});

test("a card with nothing to show leaves no gap", () => {
  assert.deepEqual(at(two, { c: 0 }), { a: 0, b: 110, c: 0, d: 0 });
});

test("a wide card starts below every column it covers", () => {
  assert.equal(at([...two, { id: "e", x: 0, w: 15 }], { d: 300 }).e, 420);
});

test("dragging puts a card at the nearest place, and the others make room", () => {
  const next = moveTo(two, "b", 0, 20, h(), GAP);
  assert.deepEqual(at(next, {}), { a: 110, b: 0, c: 0, d: 110 });
  // Into the other column, between its two cards. The card is wider than the column, so it moves in as far as it fits.
  const narrow = two.map((c) => (c.id === "b" ? { ...c, w: 5 } : c));
  const over = moveTo(narrow, "b", 40, 120, h(), GAP);
  assert.equal(over.find((c) => c.id === "b").x, 10);
  assert.deepEqual(at(over, {}), { a: 0, b: 110, c: 0, d: 220 });
  assert.equal(moveTo(two, "nothing", 0, 0, h(), GAP), two);
});

test("dropping a card where it was changes no place", () => {
  for (const c of two) assert.deepEqual(at(moveTo(two, c.id, c.x, at(two, {})[c.id], h(), GAP), {}), at(two, {}));
});

test("after a move the list reads top to bottom, left to right", () => {
  assert.equal(ids(moveTo(two, "b", 0, 0, h(), GAP)), "bcad");
});

test("the arrow keys move a card a column, or past the next card", () => {
  const down = nudge(two, "a", "down", h({ a: 40, b: 300 }), GAP);
  assert.deepEqual(at(down, { a: 40, b: 300 }), { b: 0, a: 310, c: 0, d: 110 });
  assert.deepEqual(at(nudge(down, "a", "up", h({ a: 40, b: 300 }), GAP), { a: 40, b: 300 }), { a: 0, b: 50, c: 0, d: 110 });
  assert.equal(nudge(two, "a", "up", h(), GAP), two);
  assert.equal(nudge(two, "a", "left", h(), GAP).find((c) => c.id === "a").x, 0);
  assert.equal(nudge(two, "c", "left", h(), GAP).find((c) => c.id === "c").x, 9);
});

test("on a phone a card moves one place in the list", () => {
  assert.equal(ids(shift(two, "b", -1)), "bacd");
  assert.equal(ids(shift(two, "a", -1)), "abcd");
  assert.equal(ids(shift(two, "d", 1)), "abcd");
});

test("resizing keeps the other edge, the smallest width, and the grid", () => {
  const min = () => 4;
  const one = (to) => resize(two, "c", to, min).find((c) => c.id === "c");
  assert.deepEqual(one({ left: 7 }), { id: "c", x: 7, w: 8 });
  assert.deepEqual(one({ left: 14 }), { id: "c", x: 11, w: 4 });
  assert.deepEqual(one({ left: -5 }), { id: "c", x: 0, w: 15 });
  assert.deepEqual(one({ right: 11 }), { id: "c", x: 10, w: 4 });
  assert.deepEqual(one({ right: 99 }), { id: "c", x: 10, w: 5 });
  assert.deepEqual(one({ h: 12.4 }), { id: "c", x: 10, w: 5, h: 12 });
  assert.deepEqual(resize([{ id: "c", x: 0, w: 5, h: 9 }], "c", { h: null }, min), [{ id: "c", x: 0, w: 5 }]);
});

test("a new card goes where it ends up highest", () => {
  const next = add(two, { id: "e", w: 5 }, h({ d: 20 }), GAP);
  assert.deepEqual(next.at(-1), { id: "e", x: 10, w: 5 });
  assert.equal(add(two, { id: "a", w: 5 }, h(), GAP), two);
  assert.deepEqual(add([], { id: "a", w: 5 }, h(), GAP), [{ id: "a", x: 0, w: 5 }]);
});

test("a stored layout is brought in line with this version", () => {
  const min = (id) => ({ a: 4, b: 2 })[id];
  for (const bad of [null, undefined, "x", 5, [], {}, { cards: "a" }]) assert.equal(clean(bad, min), null);
  assert.deepEqual(clean({ cards: [] }, min), []);
  assert.deepEqual(
    clean({ cards: [null, 3, { id: "gone", x: 0, w: 5 }, { id: "a", x: 99, w: 1, h: 1e9, opts: { rows: 5, bad: "x" } }, { id: "a", x: 0, w: 5 }, { id: "b", x: "0", w: NaN, opts: 3 }] }, min),
    [{ id: "a", x: COLS - 4, w: 4, h: 20, opts: { rows: 5 } }, { id: "b", x: 0, w: 2 }],
  );
});

test("two layouts are the same when places, heights, and settings are", () => {
  assert.ok(same(two, two.map((c) => ({ ...c }))));
  assert.ok(!same(two, two.slice(1)));
  assert.ok(!same(two, two.map((c) => (c.id === "a" ? { ...c, h: 9 } : c))));
  assert.ok(!same(two, two.map((c) => (c.id === "a" ? { ...c, opts: { rows: 5 } } : c))));
});

test("a card hidden for lack of a permission stays in the stored layout, one that was removed does not", () => {
  const hidden = (id) => id === "b";
  const draft = [two[2], two[0]]; // c moved up, d removed
  assert.equal(ids(keepHidden(draft, two, hidden)), "cab");
  assert.equal(ids(keepHidden([], [two[1]], hidden)), "b");
  assert.equal(ids(keepHidden(two, two, hidden)), "abcd");
});
