// Tests for activity.ts. Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { mock, test } from "node:test";

test("requests carry the time since the last use, and use is told when no request went out", async () => {
  mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const on = new Map();
  globalThis.window = { addEventListener: (e, f) => on.set(e, f), removeEventListener: (e) => on.delete(e) };
  const { idleHeader, watchActivity } = await import("./activity.ts");
  let told = 0;
  const stop = watchActivity(() => told++);
  mock.timers.tick(90_000);
  assert.deepEqual(idleHeader(), { "X-Idle-Seconds": "90" });
  mock.timers.tick(20_000);
  on.get("keydown")();
  assert.equal(told, 0, "a request went out 20 seconds ago");
  assert.deepEqual(idleHeader(), { "X-Idle-Seconds": "0" });
  mock.timers.tick(61_000);
  on.get("pointermove")();
  on.get("pointermove")();
  assert.equal(told, 1, "told once, not with every movement");
  stop();
  assert.equal(on.size, 0);
  mock.timers.reset();
});
