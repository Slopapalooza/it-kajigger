// Tests for companyNames.ts. Run from web/: node --test src/pages/automation/admin/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { companyNames } from "./companyNames.ts";

test("two company files with the same name are told apart by their paths", () => {
  const n = companyNames({ id: "Z:\\Books\\First.qbw", name: "First.qbw" }, { id: "C:\\Books\\First.qbw", name: "First.QBW" }, true);
  assert.deepEqual(n, { waiting: "Z:\\Books\\First.qbw", linked: "C:\\Books\\First.qbw", sameName: true });
});

test("companies of the other systems are named, with their IDs only when the names are the same", () => {
  assert.deepEqual(companyNames({ id: "2", name: "B" }, { id: "1", name: "A" }, false), { waiting: "B", linked: "A", sameName: false });
  assert.deepEqual(companyNames({ id: "2", name: "A" }, { id: "1", name: "A" }, false), { waiting: "A (ID 2)", linked: "A (ID 1)", sameName: true });
  assert.deepEqual(companyNames({ id: "2", name: "B" }, null, false), { waiting: "B", linked: "", sameName: false });
});
