// Tests for agreementEnd.ts. Run from web/: node --test src/pages/billing/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { endDateFor, endNote, neverRan } from "./agreementEnd.ts";

const today = "2026-06-15";
const active = (ends_on) => ({ status: "active", starts_on: "2026-01-01", ends_on, covers_time: true });

test("ending an active agreement shows today, also when it was to end later", () => {
  assert.equal(endDateFor("ended", active(""), active(""), today), today);
  assert.equal(endDateFor("ended", active("2026-12-31"), active("2026-12-31"), today), today);
  assert.equal(endDateFor("ended", active("2026-05-31"), active("2026-05-31"), today), "2026-05-31");
});

test("a draft, or an agreement that has not started, gets no end date", () => {
  const draft = { status: "draft", starts_on: "2026-01-01", ends_on: "2026-12-31", covers_time: true };
  assert.equal(endDateFor("ended", draft, draft, today), "");
  assert.equal(neverRan(draft, { ...draft, status: "ended" }, today), true);
  const later = { ...active("2027-06-30"), starts_on: "2026-07-01" };
  assert.equal(endDateFor("ended", later, later, today), "");
  assert.match(endNote(later, { ...later, status: "ended", ends_on: "" }, today).text, /never ran/);
});

test("changing the status back shows the saved date again", () => {
  const saved = active("2026-12-31");
  assert.equal(endDateFor("active", saved, { ...saved, status: "ended", ends_on: today }, today), "2026-12-31");
  const ended = { status: "ended", starts_on: "2026-01-01", ends_on: "2026-05-31" };
  assert.equal(endDateFor("active", ended, ended, today), "");
  assert.equal(endDateFor("ended", ended, { ...ended, status: "active", ends_on: "" }, today), "2026-05-31");
  assert.equal(endDateFor("active", { ...ended, ends_on: "2026-12-31" }, { ...ended, ends_on: "2026-12-31" }, today), "2026-12-31");
});

test("a new agreement and a change between draft and active keep the date that was typed", () => {
  assert.equal(endDateFor("ended", null, active("2026-12-31"), today), "2026-12-31");
  assert.equal(endDateFor("draft", active(""), active("2026-12-31"), today), "2026-12-31");
});

test("the note warns only while an ended agreement goes on covering labor", () => {
  const at = (ends_on, covers_time = true) => endNote(active(""), { ...active(ends_on), status: "ended", covers_time }, today);
  assert.equal(at("2026-12-31").warn, true);
  assert.equal(at("2026-12-31", false).warn, false);
  assert.equal(at(today).warn, false);
  assert.match(at("").text, /ends today/);
  assert.equal(endNote(active(""), active("2026-12-31"), today), null);
  const ended = (ends_on) => ({ ...active(ends_on), status: "ended" });
  assert.match(endNote(ended("2026-05-31"), ended(""), today).text, /the saved one stays/); // the server keeps it
  assert.match(endNote(ended(""), ended(""), today).text, /covers no labor/);
});
