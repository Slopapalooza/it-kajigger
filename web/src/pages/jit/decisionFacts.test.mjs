// Tests for decisionFacts.ts. Run from web/: node --test src/pages/jit/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { decisionMessage } from "./decisionFacts.ts";

test("a refused approval is never reported as approved, on a Windows prompt or any other route", () => {
  for (const native of [true, false]) {
    for (const continuation of ["auto", "user_yes", undefined]) {
      const m = decisionMessage("approve", native, { grant_state: "refused", grant_refusal: "The device is isolated.", continuation });
      assert.equal(m.error, true);
      assert.equal(m.text, "The approval is recorded, but the server refused to issue the grant: The device is isolated.");
    }
    assert.deepEqual(decisionMessage("approve", native, { grant_state: "refused", grant_refusal: null }),
      { text: "The approval is recorded, but the server refused to issue the grant.", error: true });
  }
});

test("an approved Windows prompt says who continues it", () => {
  assert.match(decisionMessage("approve", true, { grant_state: "none", continuation: "auto" }).text, /without a second Yes/);
  for (const res of [{ grant_state: "none", continuation: "user_yes" }, { grant_state: "none" }, undefined]) {
    const m = decisionMessage("approve", true, res);
    assert.match(m.text, /^Approved\. The user chooses Yes/);
    assert.ok(!m.error);
  }
});

test("the other decisions keep their messages", () => {
  assert.deepEqual(decisionMessage("approve", false, { grant_state: "none" }), { text: "Approved once." });
  assert.deepEqual(decisionMessage("deny", false, { grant_state: "none" }), { text: "Denied. The user sees your note." });
  assert.deepEqual(decisionMessage("needs_info", false, { grant_state: "none" }), { text: "Sent to the user." });
});
