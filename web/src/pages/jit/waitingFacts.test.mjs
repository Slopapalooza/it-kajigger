// Tests for waitingFacts.ts (the waiting-request toast). Run from web/: node --test src/pages/jit/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { approvableBy, claimIds, newlyWaiting } from "./waitingFacts.ts";

const row = (id, extra = {}) => ({ id, state: "awaiting_approval", needs_security: false, ...extra });
const ids = (rows) => rows.map((r) => r.id);

test("the first answer announces nothing: what is already waiting counts as seen", () => {
  const r = newlyWaiting([row(1), row(2)], null, false);
  assert.deepEqual(r.fresh, []);
  assert.deepEqual([...r.seen].sort(), [1, 2]);
});

test("a request toasts once, on the answer where it first waits", () => {
  let seen = newlyWaiting([row(1)], null, false).seen;
  const second = newlyWaiting([row(2), row(1)], seen, false);
  assert.deepEqual(ids(second.fresh), [2]);
  const third = newlyWaiting([row(2), row(1)], second.seen, false);
  assert.deepEqual(third.fresh, []);
  // It left the list and came back: still no second toast.
  seen = newlyWaiting([row(1)], third.seen, false).seen;
  assert.deepEqual(newlyWaiting([row(2), row(1)], seen, false).fresh, []);
});

test("only requests this technician can approve count", () => {
  assert.equal(approvableBy(row(3, { needs_security: true }), false), false);
  assert.equal(approvableBy(row(3, { needs_security: true }), true), true);
  assert.equal(approvableBy(row(4, { state: "awaiting_confirmation" }), true), false);
  assert.equal(approvableBy(row("5"), true), false);
  // Technician Mode requests can only be denied from the queue.
  assert.equal(approvableBy(row(8, { kind: "techmode" }), true), false);
  assert.equal(approvableBy(row(9, { kind: "techmode_launch" }), true), false);
  assert.equal(approvableBy(row(10, { kind: "app" }), false), true);
  // A prompt whose command line is hidden from this technician needs jit.security; a missing flag reads as false.
  assert.equal(approvableBy(row(11, { approve_needs_security: true }), false), false);
  assert.equal(approvableBy(row(11, { approve_needs_security: true }), true), true);
  assert.equal(approvableBy(row(12, { approve_needs_security: undefined }), false), true);
  const seen = newlyWaiting([], null, false).seen;
  assert.deepEqual(ids(newlyWaiting([row(6, { needs_security: true }), row(7)], seen, false).fresh), [7]);
});

test("the seen set stays bounded", () => {
  let seen = newlyWaiting([], null, false).seen;
  for (let i = 1; i <= 20; i++) seen = newlyWaiting([row(i)], seen, false, 5).seen;
  assert.deepEqual([...seen], [16, 17, 18, 19, 20]);
});

/** localStorage as a Map. */
const memoryStore = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => void m.set(k, String(v)) };
};

test("on plain http (no navigator.locks) a request is still claimed once, without throwing", async () => {
  // The page passes navigator.locks, which is undefined on an insecure origin; Node 24 has its own, so pass undefined.
  const store = memoryStore();
  assert.deepEqual([...(await claimIds("k", [140], store, undefined))], [140]);
  assert.deepEqual([...(await claimIds("k", [140], store, undefined))], []); // the other tab, or the next poll
  assert.deepEqual([...(await claimIds("k", [140, 141], store, null))], [141]);
  assert.equal(store.getItem("k"), "[140,141]");
});

test("with Web Locks the claim runs inside the lock; a failing lock falls back to claiming without it", async () => {
  const store = memoryStore();
  const names = [];
  const locks = { request: async (name, cb) => (names.push(name), cb()) };
  assert.deepEqual([...(await claimIds("k", [7], store, locks))], [7]);
  assert.deepEqual(names, ["k"]);
  const broken = { request: async () => { throw new Error("SecurityError"); } };
  assert.deepEqual([...(await claimIds("k", [7, 8], store, broken))], [8]);
});

test("without a usable store every tab shows the toast", async () => {
  assert.deepEqual([...(await claimIds("k", [1, 2], null, undefined))], [1, 2]);
  const throwing = { getItem: () => { throw new Error("blocked"); }, setItem: () => {} };
  assert.deepEqual([...(await claimIds("k", [1], throwing, undefined))], [1]);
  const garbage = memoryStore();
  garbage.setItem("k", "{not json");
  assert.deepEqual([...(await claimIds("k", [3], garbage, undefined))], [3]);
});

test("the stored ids stay bounded", async () => {
  const store = memoryStore();
  for (let i = 1; i <= 10; i++) await claimIds("k", [i], store, undefined, 4);
  assert.equal(store.getItem("k"), "[7,8,9,10]");
});

