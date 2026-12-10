// Tests for eventFacts.ts (contract item 92). Run from web/: node --test src/pages/jit/*.test.mjs
// Node 24 loads the TypeScript module by stripping its types; nothing else is needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { eventDetails, REPORTED_PROCESS_NAME_LABEL, reportedProcessName, unseenSignInSentence, unseenWarningText, withReportedProcessName } from "./eventFacts.ts";

const HEAD = "Signed in, but the first process was not seen, so it was not compared with the file";

test("a reported process name is always labeled as reported by Windows and not checked", () => {
  const text = withReportedProcessName(HEAD, { lease_id: "a06f", process_name: "setup.exe" });
  assert.equal(text, `${HEAD}. Program name reported by Windows (not checked): setup.exe`);
  assert.equal(REPORTED_PROCESS_NAME_LABEL, "Program name reported by Windows (not checked)");
  assert.doesNotMatch(text, /program that ran|ran as/i);
});

test("no period is doubled after a sentence that ends with one", () => {
  assert.equal(withReportedProcessName("Check the device.", { process_name: "x.exe" }), "Check the device. Program name reported by Windows (not checked): x.exe");
});

test("without a usable process name the sentence is unchanged", () => {
  for (const data of [null, undefined, {}, { process_name: null }, { process_name: 42 }, { process_name: "   " }]) {
    assert.equal(withReportedProcessName(HEAD, data), HEAD);
    assert.equal(reportedProcessName(data), null);
  }
});

test("the name is trimmed and capped at 260 characters", () => {
  assert.equal(reportedProcessName({ process_name: "  a.exe  " }), "a.exe");
  assert.equal(reportedProcessName({ process_name: "x".repeat(400) }).length, 260);
});

// The warning's sign_in detail (contract item 80 at e13800d).
const LABEL = "The first process was not seen, so it was not compared with the file the broker held";

test("sign_in seen: the account signed in, but its first program was never seen", () => {
  assert.equal(unseenWarningText(LABEL, { lease_id: "a06f", sign_in: "seen" }),
    "The temporary account signed in, but its first program was never seen. It was not compared with the file Admin Access checked.");
});

test("sign_in not_ruled_out: a sign-in could not be ruled out, and no first program was seen", () => {
  assert.equal(unseenWarningText(LABEL, { lease_id: "d77e", sign_in: "not_ruled_out" }),
    "Admin Access could not rule out a sign-in by the temporary account, and no first program was seen. It was not compared with the file Admin Access checked.");
});

test("any other sign_in, or none: no sentence about the sign-in", () => {
  for (const data of [null, {}, { sign_in: null }, { sign_in: "maybe" }, { sign_in: "toString" }, { sign_in: "constructor" }, { sign_in: 1 }]) {
    assert.equal(unseenSignInSentence(data), null);
    assert.equal(unseenWarningText(LABEL, data), LABEL);
    assert.doesNotMatch(unseenWarningText(LABEL, data), /signed in|sign-in/i);
  }
});

test("with a reported process name, the sign-in sentence comes first and the name keeps its label", () => {
  const data = { sign_in: "not_ruled_out", process_name: "setup.exe" };
  assert.equal(withReportedProcessName(unseenWarningText(LABEL, data), data),
    "Admin Access could not rule out a sign-in by the temporary account, and no first program was seen. It was not compared with the file Admin Access checked. Program name reported by Windows (not checked): setup.exe");
});

test("a broker warning's details are read from data.data, over its category, severity and message (WS1 29bbe30)", () => {
  const body = { lease_id: "a06f", data: { category: "native_first_process_unseen", severity: "warning", message: "m", data: { lease_id: "a06f", sign_in: "seen", process_name: "setup.exe" } } };
  const d = eventDetails(body);
  assert.equal(d.sign_in, "seen");
  assert.equal(d.process_name, "setup.exe");
  assert.equal(d.category, "native_first_process_unseen");
  assert.equal(unseenWarningText(LABEL, d), unseenWarningText(LABEL, { sign_in: "seen" }));
  // Any other event's details are body.data as they are; data.data is not read without a category.
  assert.deepEqual(eventDetails({ data: { state: "started", data: { state: "x" } } }), { state: "started", data: { state: "x" } });
  for (const b of [null, undefined, {}, { data: null }, { data: [] }, { data: "x" }]) assert.deepEqual(eventDetails(b), {});
  assert.deepEqual(eventDetails({ data: { category: "c", data: ["x"] } }), { category: "c", data: ["x"] });
});
