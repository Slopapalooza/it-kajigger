// Tests for antivirusFacts.ts (the state column of the Antivirus page). Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { defenderSilent, protectionState } from "./antivirusFacts.ts";

const row = (extra = {}) => ({ status: { realtime_enabled: true }, other_products: [], active_threats: 0, av_report_overdue: false, ...extra });

test("a current report without problems is protected", () => {
  assert.equal(protectionState(row(), false), "protected");
  assert.equal(protectionState(row(), true), "problem");
});

test("a report that is overdue is never protected, whatever it says", () => {
  assert.equal(protectionState(row({ av_report_overdue: true }), false), "unknown");
  assert.equal(protectionState(row({ av_report_overdue: true }), true), "unknown");
  assert.equal(protectionState(row({ av_report_overdue: true, active_threats: 1 }), true), "problem");
});

test("a Defender that does not answer is a problem unless another product is on", () => {
  const silent = { status: null, status_error: "0x800106ba" };
  assert.equal(protectionState(row(silent), true), "problem");
  assert.equal(protectionState(row({ ...silent, other_products: [{ enabled: true }] }), false), "unknown");
  assert.equal(defenderSilent("0x800106ba", [{ enabled: false }]), true);
  assert.equal(defenderSilent(null, []), false);
});

test("a device that reported no status is unknown", () => {
  assert.equal(protectionState(row({ status: null, other_products: null }), true), "unknown");
});
