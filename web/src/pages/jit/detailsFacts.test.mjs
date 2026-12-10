// Tests for detailsFacts.ts (ND-M1). Run from web/: node --test src/pages/jit/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { DETAILS_NOT_READ_REUSE, detailsUnread, UNIDENTIFIED_REUSE, UNIDENTIFIED_UNKNOWNS, unidentifiedAcknowledgment, unidentifiedReuse } from "./detailsFacts.ts";

const args = { exact: "", display: "", redacted: 0, truncated: false, exact_length: 0 };

test("details not opened and nothing shown: not read, never 'showed none'", () => {
  assert.equal(detailsUnread({ details_opened: false, path: null, arguments: null }), true);
});

test("details opened and nothing shown: the prompt really showed none", () => {
  assert.equal(detailsUnread({ details_opened: true, path: null, arguments: null }), false);
});

test("a location or command line on screen means the details were open, whoever opened them", () => {
  assert.equal(detailsUnread({ details_opened: false, path: "C:\\x.exe", arguments: null }), false);
  assert.equal(detailsUnread({ details_opened: false, path: null, arguments: args }), false);
});

test("the class reason details_not_read decides; a missing or odd details_opened counts as not opened", () => {
  assert.equal(detailsUnread({ details_opened: true, path: null, arguments: null }, "details_not_read"), true);
  assert.equal(detailsUnread({ path: null, arguments: null }), true);
  assert.equal(detailsUnread({ details_opened: "yes", path: "", arguments: undefined }), true);
  assert.equal(detailsUnread(null), true);
});

test("one acknowledgment for every unidentified prompt: the reach by class reason, then what is unknown (item 107)", () => {
  assert.equal(unidentifiedReuse("details_not_read"), DETAILS_NOT_READ_REUSE);
  assert.equal(unidentifiedReuse("layout_unknown"), UNIDENTIFIED_REUSE);
  assert.equal(unidentifiedReuse(null), UNIDENTIFIED_REUSE);
  for (const reason of ["details_not_read", "layout_unknown"]) {
    const text = unidentifiedAcknowledgment(reason);
    assert.ok(text.startsWith("I understand that nothing identifies this program. "));
    assert.ok(text.includes(unidentifiedReuse(reason)) && text.includes(UNIDENTIFIED_UNKNOWNS));
    assert.ok(text.endsWith(" I approve it anyway."));
  }
  assert.ok(!unidentifiedAcknowledgment("layout_unknown").includes(DETAILS_NOT_READ_REUSE));
});

