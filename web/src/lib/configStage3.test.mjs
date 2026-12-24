// Tests for the device name pattern in configStage3.ts. Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { previewName, safeNamePatternProblem, TYPE_WORDS, usesType } from "./configStage3.ts";

const sample = { type: "laptop", serial: "PF3K7Q2M", client: "ACME", asset: "A1042", random4: "K7XM" };

test("the type of device is a part of the name, whole or cut", () => {
  assert.equal(previewName("{client}-{type:3}-{serial:4}", sample).name, "ACME-LAP-7Q2M");
  assert.equal(previewName("{Type}-{asset}", { ...sample, type: "vm" }).name, "VM-A1042");
  for (const ok of ["{type}-{serial:4}", "PC-{type:1}{serial}", "{type:7}"]) assert.equal(safeNamePatternProblem(ok), null, ok);
  for (const bad of ["{type:0}", "{type:8}", "{type:}", "{kind}"]) assert.ok(safeNamePatternProblem(bad), bad);
});

test("a pattern that fits a laptop may not fit a desktop", () => {
  const fits = (type) => !previewName("{client}-{type}-{serial:4}", { ...sample, client: "ACM", type }).problem;
  assert.deepEqual(TYPE_WORDS.filter((t) => !fits(t)), ["desktop"]);
  assert.ok(usesType("A-{TYPE:3}") && !usesType("{serial}-type"));
});
