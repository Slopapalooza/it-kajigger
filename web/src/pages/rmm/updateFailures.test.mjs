// Tests for updateFailures.ts (Windows updates that fail). Run from web/: node --test src/pages/rmm/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { causeText, confidenceLabel, failureSummary, mayInstall, repairHelp, repairLabel, repairOutcome, REPAIRS } from "./updateFailures.ts";

test("a failure is summed up with its code, or says that there is none", () => {
  assert.equal(failureSummary({ times: 3, code: "0xC19001E1" }), "Failed 3 times, error 0xC19001E1");
  assert.equal(failureSummary({ times: 1, code: "0x80070070" }), "Failed once, error 0x80070070");
  assert.equal(failureSummary({ times: 0 }), "Failed once, without an error code");
});

test("a cause reads as one text, with what the device found when there is something", () => {
  assert.equal(causeText({ title: "A.", detail: "B.", next: "C." }), "A. B. C.");
  assert.equal(causeText({ title: "A.", next: "C." }), "A. C.");
});

test("every repair says whether the device restarts", () => {
  for (const r of REPAIRS) {
    assert.ok(repairLabel[r]);
    assert.match(repairHelp[r], r === "restart" ? /restarts/ : /doesn't restart/);
  }
});

test("a repair's outcome gives the reason it failed", () => {
  assert.equal(repairOutcome({ status: "failed", error: "The device did not restart." }), "Failed: The device did not restart.");
  assert.equal(repairOutcome({ status: "failed" }), "Failed");
  assert.match(repairOutcome({ status: "restarting" }), /restart/);
});

test("an update nobody approved is not installed after a repair", () => {
  assert.deepEqual(["pending", "approved", "failed", "rejected"].map((status) => mayInstall({ status })), [false, true, true, false]);
  assert.equal(confidenceLabel.unknown, "Unknown");
});
