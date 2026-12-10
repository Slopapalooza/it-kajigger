// Tests for renewFacts.ts (the Renew dialog). Run from web/: node --test src/pages/jit/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { fallbackMinutes, initialPick, keepPick, refusalReason, renewChoices } from "./renewFacts.ts";

const now = Date.parse("2026-12-09T12:00:00Z");
const at = (min) => new Date(now + min * 60_000).toISOString();
const blocks = (choices) => Object.fromEntries(choices.map((c) => [c.minutes, c.block]));

test("a length that would end the access before its current deadline is blocked", () => {
  assert.deepEqual(blocks(renewChoices(now, at(15.5), null)),
    { 5: "ends_earlier", 10: "ends_earlier", 15: "ends_earlier", 30: null, 45: null, 60: null });
});

test("ending exactly at the current deadline is allowed (the server refuses only earlier)", () => {
  assert.equal(blocks(renewChoices(now, at(15), null))[15], null);
});

test("a length past the maximum deadline is blocked", () => {
  assert.deepEqual(blocks(renewChoices(now, at(12), at(40))),
    { 5: "ends_earlier", 10: "ends_earlier", 15: null, 30: null, 45: "past_maximum", 60: "past_maximum" });
});

test("nothing fits when the deadline is over an hour away, or the maximum is already reached", () => {
  assert.ok(renewChoices(now, at(75), null).every((c) => c.block === "ends_earlier"));
  assert.ok(renewChoices(now, at(2), at(3)).every((c) => c.block !== null));
});

test("a missing or unreadable deadline leaves the check to the server", () => {
  for (const v of [null, undefined, "", "soon", 42]) assert.ok(renewChoices(now, v, v).every((c) => c.block === null));
});

test("the refusal reason drops the server's lead, keeps its words, and marks a cut", () => {
  assert.equal(refusalReason("renewal refused: the renewal would pass the maximum of 30 minutes for this access"),
    "the renewal would pass the maximum of 30 minutes for this access.");
  assert.equal(refusalReason("only an active lease can be renewed"), "only an active lease can be renewed.");
  assert.equal(refusalReason("renewal refused: "), null);
  assert.equal(refusalReason(undefined), null);
  const long = refusalReason("x".repeat(400));
  assert.ok(long.length < 400 && long.includes("[shortened: 400 characters in full]"));
});

test("the dialog starts on 15 minutes, or the nearest shorter length that fits", () => {
  assert.equal(initialPick(renewChoices(now, at(12), null)), 15);
  assert.equal(initialPick(renewChoices(now, at(2), at(12))), 10);
  assert.equal(initialPick(renewChoices(now, at(20), null)), 30);
  assert.equal(initialPick(renewChoices(now, at(75), null)), null);
});

test("a pick that stops fitting steps down, never up, or clears", () => {
  const later = renewChoices(now, at(2), at(40));
  assert.equal(keepPick(later, 30), 30);
  assert.equal(keepPick(later, 45), 30);
  assert.equal(keepPick(renewChoices(now, at(25), at(40)), 15), null);
  assert.equal(keepPick(later, null), null);
});

test("when nothing fits, one length stays sendable: the nearest to fitting", () => {
  assert.equal(fallbackMinutes(renewChoices(now, at(75), null)), 60);
  assert.equal(fallbackMinutes(renewChoices(now, at(2), at(3))), 5);
  assert.equal(fallbackMinutes(renewChoices(now, at(12), null)), null);
});
