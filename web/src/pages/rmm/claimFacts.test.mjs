// Tests for claimFacts.ts (computers that wait to be accepted as a device). Run from web/: node --test src/pages/rmm/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { claimLockdown, claimLockdownEffect, claimPassword, claimReason, claimRows } from "./claimFacts.ts";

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

test("a device in lockdown says that the waiting computer may be out of it", () => {
  const device = { isolation_desired: true };
  assert.match(claimLockdown(device, { isolated: false }), /the waiting computer is not/);
  assert.match(claimLockdown(device, { isolated: null }), /will show when it connects/);
  assert.match(claimLockdown(device, { isolated: true }), /waiting computer says that it is too/);
  assert.match(claimLockdown({ isolation_desired: false }, { isolated: true }), /this device is not/);
  for (const isolated of [false, null]) assert.equal(claimLockdown({ isolation_desired: false }, { isolated }), null);
});

test("each decision says what becomes of the lockdown", () => {
  const effect = (isolation_desired, isolated) => claimLockdownEffect({ isolation_desired, name: "PC-A" }, { isolated, hostname: "PC-B" });
  for (const isolated of [true, false, null]) assert.match(effect(true, isolated).accept, /applies to this computer/);
  for (const isolated of [false, null]) {
    assert.match(effect(true, isolated).reject, /lockdown of PC-A does not apply/);
    assert.match(effect(true, isolated).separate, /PC-B is not in one/);
    assert.deepEqual(effect(false, isolated), { accept: "", reject: "", separate: "" });
  }
  assert.match(effect(false, true).accept, /Its lockdown ends/);
  for (const desired of [true, false]) {
    assert.match(effect(desired, true).reject, /until the agent is uninstalled/);
    assert.match(effect(desired, true).separate, /until you release it/);
  }
});

test("accepting says whose the stored administrator password is, when there is one", () => {
  assert.match(claimPassword({ has_password: true, managed: true }), /is that of the computer before until this one rotates it\.$/);
  assert.match(claimPassword({ has_password: true, managed: false }), /is that of the computer before\.$/);
  for (const none of [{ has_password: false, managed: true }, null, undefined]) assert.equal(claimPassword(none), "");
});

test("what differs comes first", () => {
  const facts = [{ field: "serial", match: "unknown" }, { field: "hostname", match: "same" }, { field: "address", match: "different" }];
  assert.deepEqual(claimRows(facts).map((f) => f.field), ["address", "hostname", "serial"]);
  assert.equal(facts[0].field, "serial", "the answer itself is not reordered");
  assert.deepEqual(claimRows(null), []);
});
