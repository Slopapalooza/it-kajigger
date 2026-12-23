// Tests for voidNote.ts. Run from web/: node --test src/pages/billing/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { voidNote } from "./voidNote.ts";

const time = [{ kind: "item" }, { kind: "time" }];
const on = { auto_bill: "monthly", auto_bill_time: true };

test("with automatic billing, the question says that the time is invoiced again", () => {
  assert.match(voidNote(time, on), /becomes unbilled again\. Automatic billing puts it on another invoice, unless you set it to not billable/);
});

test("without automatic billing of time, it only says that the time becomes unbilled", () => {
  for (const client of [{ ...on, auto_bill: "off" }, { ...on, auto_bill_time: false }, undefined]) {
    assert.equal(voidNote(time, client), "The time on it becomes unbilled again.");
  }
});

test("an invoice without time says nothing about it", () => {
  assert.equal(voidNote([{ kind: "item" }, { kind: "material" }], on), null);
  assert.equal(voidNote([], on), null);
});
