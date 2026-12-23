// Tests for patchScans.ts. Run from web/: node --test src/pages/rmm/*.test.mjs
// Node 24 loads the TypeScript module by stripping its types; nothing else is needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { scanNotices, updatesKnown } from "./patchScans.ts";

const now = Date.parse("2026-12-22T12:00:00Z");
const daysAgo = (n) => new Date(now - n * 86_400_000).toISOString();
const complete = { state: "complete" };

test("an empty list is known to be empty only after a recent full search", () => {
  assert.equal(updatesKnown(null, now), false);
  assert.equal(updatesKnown({}, now), false);
  assert.equal(updatesKnown({ last_scan_at: "not a date" }, now), false);
  assert.equal(updatesKnown({ last_scan_at: daysAgo(1) }, now), true);
  assert.equal(updatesKnown({ last_scan_at: daysAgo(31) }, now), false);
});

test("a full search needs no notice", () => {
  assert.deepEqual(scanNotices({ last_scan_at: daysAgo(1), scans: { os: complete, software: complete } }, 3, null, now), []);
  assert.deepEqual(scanNotices({ last_scan_at: daysAgo(1) }, 3, null, now), [], "an agent that does not say");
  assert.deepEqual(scanNotices(null, 0, null, now), [], "a device that never reported");
});

test("a search Windows Update did not answer is named with its reason and the last full one", () => {
  const [n, ...rest] = scanNotices({ last_scan_at: daysAgo(9), scans: { os: { state: "incomplete", error: "Windows Update could not be reached" }, software: complete } }, 0, null, now);
  assert.equal(rest.length, 0);
  assert.equal(n.kind, "os");
  assert.equal(n.reason, "Windows Update could not be reached.");
  assert.equal(n.since, daysAgo(9));
});

test("a list nobody renewed for a month says so", () => {
  const [n] = scanNotices({ last_scan_at: daysAgo(45) }, 0, null, now);
  assert.equal(n.kind, "os");
  assert.match(n.text, /30 days/);
});

test("third-party updates: an unanswered source always, a missing Chocolatey only with updates listed", () => {
  const at = { last_scan_at: daysAgo(1), software_scan_at: daysAgo(4) };
  const [n] = scanNotices({ ...at, scans: { os: complete, software: { state: "incomplete", error: "x." } } }, 0, null, now);
  assert.deepEqual([n.kind, n.reason, n.since], ["software", "x.", daysAgo(4)]);
  const absent = { ...at, scans: { os: complete, software: { state: "absent", error: "Chocolatey is not installed on this device" } } };
  assert.deepEqual(scanNotices(absent, 0, null, now), []);
  assert.equal(scanNotices(absent, 2, null, now).length, 1);
});

test("while the server cannot read a Chocolatey setting, one banner says so, and other causes keep their notice", () => {
  const at = { last_scan_at: daysAgo(1), software_scan_at: daysAgo(4) };
  const problem = "the Chocolatey license could not be read";
  const incomplete = { ...at, scans: { os: { state: "incomplete", error: "Windows Update could not be reached" }, software: { state: "incomplete", error: "left out" } } };
  assert.deepEqual(scanNotices(incomplete, 2, problem, now).map((n) => n.kind), ["os"]);
  assert.deepEqual(scanNotices(incomplete, 2, null, now).map((n) => n.kind), ["os", "software"], "and after it can");
  const absent = { ...at, scans: { os: complete, software: { state: "absent", error: "Chocolatey is not installed on this device" } } };
  assert.deepEqual(scanNotices(absent, 2, problem, now).map((n) => n.kind), ["software"]);
});
