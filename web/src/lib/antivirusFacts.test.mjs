// Tests for antivirusFacts.ts (the state column of the Antivirus page). Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { defenderSilent, lockdownHint, overdueText, protectionState } from "./antivirusFacts.ts";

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

test("another known product is shown as such, neither protected nor a problem", () => {
  const known = { av_known_product: "Northwall Endpoint Security" };
  assert.equal(protectionState(row({ ...known, av_report_overdue: true }), false), "other");
  assert.equal(protectionState(row({ ...known, status: null, status_error: "0x800106ba" }), false), "other");
  assert.equal(protectionState(row({ ...known, active_threats: 1 }), true), "problem");
});

test("an agent that cannot tell is a reason to update it, not a missing report", () => {
  assert.equal(overdueText("agent_outdated", "Dec 1"), "Antivirus not known: update the agent to see this");
  assert.equal(overdueText("agent_outdated", ""), "Antivirus not known: update the agent to see this");
  assert.equal(overdueText("overdue", "Dec 1"), "No antivirus report since Dec 1");
  assert.equal(overdueText("waiting", ""), "No current antivirus report");
});

test("a device locked down without DNS is to be released before the server moves", () => {
  assert.match(lockdownHint(true, false), /blocks DNS: release the device before/);
  assert.equal(lockdownHint(true, true), null);
  assert.equal(lockdownHint(true, undefined), null);
  assert.equal(lockdownHint(false, false), null);
});

test("a Defender that does not answer is a problem unless another product is on", () => {
  const silent = { status: null, status_error: "0x800106ba" };
  assert.equal(protectionState(row(silent), true), "problem");
  assert.equal(protectionState(row({ ...silent, other_products: [{ enabled: true }] }), false), "protected");
  assert.equal(protectionState(row({ status: null, other_products: [{ enabled: false }] }), true), "problem");
  assert.equal(defenderSilent("0x800106ba", [{ enabled: false }]), true);
  assert.equal(defenderSilent(null, []), false);
});

test("a device that reported no status is unknown", () => {
  assert.equal(protectionState(row({ status: null, other_products: null }), true), "unknown");
});
