// Tests for claimFacts.ts (computers that wait to be accepted as a device). Run from web/: node --test src/pages/rmm/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { claimReason, claimRows } from "./claimFacts.ts";

test("a device whose own agent is connected never reads as a normal reinstall", () => {
  for (const claims of [[{ held_key_until: null }], [{ held_key_until: "2026-12-01T00:00:00Z" }], [{ held_key_until: null }, { held_key_until: null }]]) {
    const text = claimReason({ connected: true }, claims);
    assert.match(text, /another computer/);
    assert.doesNotMatch(text, /normal/);
  }
});

test("one computer that waits for a device that is gone reads as a reinstall, several do not", () => {
  assert.match(claimReason({ connected: false }, [{ held_key_until: null }]), /installed again/);
  assert.match(claimReason({ connected: false }, [{ held_key_until: "2026-12-01T00:00:00Z" }]), /restored from a backup/);
  assert.match(claimReason({ connected: false }, [{ held_key_until: null }, { held_key_until: null }]), /At most one/);
});

test("what differs comes first", () => {
  const facts = [{ field: "serial", match: "unknown" }, { field: "hostname", match: "same" }, { field: "address", match: "different" }];
  assert.deepEqual(claimRows(facts).map((f) => f.field), ["address", "hostname", "serial"]);
  assert.equal(facts[0].field, "serial", "the answer itself is not reordered");
  assert.deepEqual(claimRows(null), []);
});
