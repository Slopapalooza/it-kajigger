// Tests for publisherFacts.ts (delegation item 88). Run from web/: node --test src/pages/jit/*.test.mjs
// Node 24 loads the TypeScript module by stripping its types; nothing else is needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { NO_VERIFIED_PUBLISHER_TEXT, publisherProblem, publisherState } from "./publisherFacts.ts";

const FALSE_TEXT = "Windows shows no verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start.";
const NULL_TEXT = "Admin Access could not read whether Windows showed a verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start.";

test("true with a name: verified, so no acknowledgment and no problem note", () => {
  const s = publisherState({ publisher_verified: true, publisher: "Contoso Ltd." });
  assert.equal(s, "verified");
  assert.equal(publisherProblem(s), null);
});

test("true without a name: treated as unverified, never as verified", () => {
  assert.equal(publisherState({ publisher_verified: true, publisher: null }), "unverified");
  assert.equal(publisherState({ publisher_verified: true, publisher: "" }), "unverified");
});

test("false: Windows showed no verified publisher, and the sentence is unchanged", () => {
  const s = publisherState({ publisher_verified: false, publisher: "Unknown" });
  assert.equal(s, "unverified");
  assert.equal(NO_VERIFIED_PUBLISHER_TEXT[s], FALSE_TEXT);
  assert.equal(publisherProblem(s), "No verified publisher: the name is only a file name.");
});

test("null: not checked, with its own sentence (item 88), even when a publisher name was read", () => {
  for (const o of [{ publisher_verified: null, publisher: "Contoso Ltd." }, { publisher_verified: null, publisher: null }, { publisher: "Contoso Ltd." }]) {
    const s = publisherState(o);
    assert.equal(s, "not_checked");
    assert.equal(NO_VERIFIED_PUBLISHER_TEXT[s], NULL_TEXT);
    assert.notEqual(NO_VERIFIED_PUBLISHER_TEXT[s], FALSE_TEXT);
    assert.match(publisherProblem(s), /could not read whether Windows showed a verified publisher/);
  }
});
