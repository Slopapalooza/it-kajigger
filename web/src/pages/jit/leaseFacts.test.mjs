// Tests for leaseFacts.ts (contract item 80). Run from web/: node --test src/pages/jit/*.test.mjs
// Node 24 loads the TypeScript module by stripping its types; nothing else is needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { eventLeaseId, firstProcessUnseen, leaseContextFrom, NOT_COMPARED_EVENT, nothingCompared, nothingComparedReason, NOTHING_COMPARED_TEXT, unmatchedFirstProcessText, unseenWorkEndedText } from "./leaseFacts.ts";

/** A native lease whose account signed in, with the given workload. */
const lease = (workload, signedIn = true) => ({
  route: "native_uac",
  exchange: {
    state: signedIn ? "started" : "released", prepared_at: "t0", released_at: "t1", authenticated_at: signedIn ? "t2" : null,
    started_at: signedIn ? "t3" : null, credential_closed_at: "t4", reason_code: null,
  },
  workload,
});
const noProcess = { state: "no_process", first_process: null, ended_at: null, untracked: [] };
const program = { promptKind: "program", fileHeld: true };

test("a program prompt whose file was held, signed in, no process ever seen: not seen", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), program), true);
});

test("the recorded event decides when the page has it", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), { unseenEvent: true }), true);
});

test("an installer package ending no_process keeps the completion-unknown wording", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), { promptKind: "installer_package", fileHeld: true }), false);
});

test("a COM prompt ending no_process is never not seen", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), { promptKind: "com_class", fileHeld: false }), false);
});

test("another kind is never not seen", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), { promptKind: "packaged_app", fileHeld: true }), false);
});

test("a program prompt with no held file is never not seen", () => {
  assert.equal(firstProcessUnseen(lease(noProcess), { promptKind: "program", fileHeld: false }), false);
});

test("no sign-in: nothing to say", () => {
  assert.equal(firstProcessUnseen(lease(noProcess, false), program), false);
});

test("a first process that was seen is compared, not not seen", () => {
  const seen = { ...noProcess, state: "ended", first_process: { pid: 1, image: "C:\\x.exe", created_at: "t3", matches: true } };
  assert.equal(firstProcessUnseen(lease(seen), program), false);
});

test("something of the account still running was seen", () => {
  assert.equal(firstProcessUnseen(lease({ ...noProcess, state: "running" }), program), false);
});

test("without the request's facts (the lease list), nothing is claimed", () => {
  assert.equal(firstProcessUnseen(lease(noProcess)), false);
  assert.equal(firstProcessUnseen(lease(noProcess), {}), false);
});

test("an unmatched first process is worded from what the page knows", () => {
  assert.match(unmatchedFirstProcessText({ fileHeld: true }), /ended before Admin Access could identify it/);
  assert.match(unmatchedFirstProcessText({ fileHeld: false }), /checked no file/);
  assert.match(unmatchedFirstProcessText(), /not compared/);
});

// Contract item 80 at e13800d: the warning also covers a sign-in the broker could not rule out, so a recorded event
// decides with or without authenticated_at.
const terminated = { state: "terminated", first_process: null, ended_at: "t9", untracked: [] };

test("a recorded event on a lease with no authenticated_at: not seen", () => {
  const l = { ...lease(noProcess, false), lease_uid: "d77e" };
  assert.equal(l.exchange.authenticated_at, null);
  assert.equal(firstProcessUnseen(l, { unseenLeases: ["d77e"] }), true);
  assert.equal(firstProcessUnseen(lease(noProcess, false), { unseenEvent: true }), true);
  // Without the event, no sign-in still claims nothing.
  assert.equal(firstProcessUnseen(l, program), false);
});

test("an event that names another lease does not count for this one", () => {
  const l = { ...lease(noProcess, false), lease_uid: "d77e" };
  assert.equal(firstProcessUnseen(l, { unseenLeases: ["b51a"] }), false);
});

test("an event that names no lease does not mark a lease whose first process was seen", () => {
  const seen = { ...noProcess, state: "running", first_process: { pid: 1, image: "C:\\x.exe", created_at: "t3", matches: true } };
  assert.equal(firstProcessUnseen({ ...lease(seen), lease_uid: "b51a" }, { unseenEvent: true }), false);
});

test("a terminated lease whose first process was not seen reads as ended by the device", () => {
  const l = { ...lease(terminated, false), lease_uid: "d77e" };
  assert.equal(unseenWorkEndedText(l, { unseenLeases: ["d77e"] }), "Ended by the device: it ended the admin session and every program of the account.");
  // Not unseen, or not terminated: the usual wording applies.
  assert.equal(unseenWorkEndedText(l, {}), null);
  assert.equal(unseenWorkEndedText({ ...lease(noProcess, false), lease_uid: "d77e" }, { unseenLeases: ["d77e"] }), null);
});

test("nothing compared: a native lease whose request held no file, or one the broker's warning names", () => {
  const native = { route: "native_uac", lease_uid: "a06f" };
  assert.equal(nothingCompared(native, { fileHeld: false }), true);
  assert.equal(nothingCompared(native, { fileHeld: true }), false);
  assert.equal(nothingCompared(native, {}), false); // without the request's facts nothing is claimed
  assert.equal(nothingCompared(native, { fileHeld: true, notComparedLeases: ["a06f"] }), true);
  assert.equal(nothingCompared({ route: "managed_launch" }, { fileHeld: false }), false);
});

test("the lease context reads the request: file held, prompt kind, and both warnings by lease", () => {
  // As the server stores a broker warning (WS1 29bbe30): the matched lease on top, the broker's details in data.data.
  const ev = (kind, lease_id) => ({ kind, body: { ...(lease_id === undefined ? {} : { lease_id }), data: { category: "x", severity: "warning", message: "", data: lease_id === undefined ? {} : { lease_id } } } });
  const ctx = leaseContextFrom({
    native: { observation: { kind: "unknown" } }, evidence: null,
    events: [ev(NOT_COMPARED_EVENT, "a06f"), ev("native.first_process_unseen"), ev("native.attempt", "x")],
  });
  assert.deepEqual(ctx, { promptKind: "unknown", fileHeld: false, unseenEvent: true, unseenLeases: [], notComparedEvent: false, notComparedLeases: ["a06f"] });
  assert.equal(leaseContextFrom({ native: null, evidence: null }).fileHeld, null);
});

test("an event's lease: the body's lease_id, else the broker's own details, never body.data.lease_id (WS1 29bbe30)", () => {
  assert.equal(eventLeaseId({ lease_id: "a06f", data: { data: { lease_id: "zzzz" } } }), "a06f");
  assert.equal(eventLeaseId({ data: { category: "native_first_process_unseen", data: { lease_id: "d77e" } } }), "d77e");
  assert.equal(eventLeaseId({ data: { lease_id: "b51a" } }), null);
  for (const body of [null, undefined, {}, { lease_id: "" }, { lease_id: 7 }, { data: "x" }, { data: { data: ["d77e"] } }, { data: { data: { lease_id: 5 } } }]) {
    assert.equal(eventLeaseId(body), null);
  }
});

test("nothing compared: the lease's own nothing_compared decides; the inference only when it is absent", () => {
  const native = { route: "native_uac", lease_uid: "f20b" };
  assert.equal(nothingCompared({ ...native, nothing_compared: true }, { fileHeld: true }), true);
  assert.equal(nothingCompared({ ...native, nothing_compared: false }, { fileHeld: false, notComparedLeases: ["f20b"] }), false);
  assert.equal(nothingCompared({ ...native, nothing_compared: null }, { fileHeld: false }), true);
  assert.equal(nothingCompared({ ...native, nothing_compared: null }, { fileHeld: true }), false);
  assert.equal(nothingCompared({ route: "managed_launch", nothing_compared: true }, {}), false);
});

test("nothing compared says why: not a program file, no file held, or no claimed cause (DNR-N5)", () => {
  const lease = { route: "native_uac", lease_uid: "f20b", nothing_compared: true };
  assert.equal(nothingComparedReason(lease, { promptKind: "installer_package", fileHeld: true }), "not_program");
  assert.equal(nothingComparedReason(lease, { promptKind: "com_class", fileHeld: false }), "not_program");
  // An unknown kind is a prompt whose details were not read: never called "not a program".
  assert.equal(nothingComparedReason(lease, { promptKind: "unknown", fileHeld: false }), "no_file");
  assert.equal(nothingComparedReason(lease, { promptKind: "program", fileHeld: true, notComparedLeases: ["f20b"] }), "no_file");
  assert.equal(nothingComparedReason(lease, { promptKind: "program", fileHeld: true }), "unknown");
  assert.equal(nothingComparedReason(lease, {}), "unknown");
  assert.equal(nothingComparedReason({ ...lease, nothing_compared: false }, { promptKind: "installer_package", fileHeld: false }), null);
  // Without the server's word, the page infers, the kind included, as the server does.
  assert.equal(nothingComparedReason({ route: "native_uac" }, { promptKind: "installer_package", fileHeld: true }), "not_program");
  assert.equal(nothingComparedReason({ route: "native_uac" }, { promptKind: "program", fileHeld: true }), null);
  assert.equal(nothingComparedReason({ route: "managed_launch", nothing_compared: true }, { fileHeld: false }), null);
  assert.ok(!NOTHING_COMPARED_TEXT.not_program.includes("held no file"));
  assert.ok(!/held|program file/.test(NOTHING_COMPARED_TEXT.unknown));
});
