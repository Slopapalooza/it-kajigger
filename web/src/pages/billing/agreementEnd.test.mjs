// Tests for agreementEnd.ts. Run from web/: node --test src/pages/billing/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { endDateFor, endNote, neverRan } from "./agreementEnd.ts";

const today = "2026-06-15";
// Never invoiced, unless invoiced_through is given.
const active = (ends_on, invoiced_through = "") => ({ status: "active", starts_on: "2026-01-01", ends_on, invoiced_through, covers_time: true });
const fmt = (date) => `<${date}>`;

test("ending an active agreement shows today, also when it was to end later", () => {
  assert.equal(endDateFor("ended", active(""), active(""), today), today);
  assert.equal(endDateFor("ended", active("2026-12-31"), active("2026-12-31"), today), today);
  assert.equal(endDateFor("ended", active("2026-05-31"), active("2026-05-31"), today), "2026-05-31");
});

test("ending an active agreement in an invoiced period shows the last invoiced day", () => {
  const end = (saved) => endDateFor("ended", saved, saved, today);
  assert.equal(end(active("", "2026-06-30")), "2026-06-30");
  assert.equal(end(active("2026-12-31", "2026-06-30")), "2026-06-30"); // it was to end later
  assert.equal(end(active("2026-06-20", "2026-06-30")), "2026-06-20"); // it was to end before that
  assert.equal(end(active("", "2026-05-31")), today); // the next invoice was not made yet
});

test("a draft, or an agreement that has not started, gets no end date", () => {
  const draft = { status: "draft", starts_on: "2026-01-01", ends_on: "2026-12-31", covers_time: true };
  assert.equal(endDateFor("ended", draft, draft, today), "");
  assert.equal(neverRan(draft, { ...draft, status: "ended" }, today), true);
  const later = { ...active("2027-06-30"), starts_on: "2026-07-01" };
  assert.equal(endDateFor("ended", later, later, today), "");
  assert.match(endNote(later, { ...later, status: "ended", ends_on: "" }, today, fmt).text, /never ran/);
});

test("changing the status back shows the saved date again", () => {
  const saved = active("2026-12-31");
  assert.equal(endDateFor("active", saved, { ...saved, status: "ended", ends_on: today }, today), "2026-12-31");
  const ended = { status: "ended", starts_on: "2026-01-01", ends_on: "2026-05-31", invoiced_through: "2026-05-31" };
  assert.equal(endDateFor("active", ended, ended, today), "");
  assert.equal(endDateFor("ended", ended, { ...ended, status: "active", ends_on: "" }, today), "2026-05-31");
  assert.equal(endDateFor("active", { ...ended, ends_on: "2026-12-31" }, { ...ended, ends_on: "2026-12-31" }, today), "2026-12-31");
  // Its end leaves no period to invoice, so it goes on.
  const paid = { ...ended, ends_on: "2026-06-30", invoiced_through: "2026-06-30" };
  assert.equal(endDateFor("active", paid, paid, today), "");
});

test("a new agreement and a change between draft and active keep the date that was typed", () => {
  assert.equal(endDateFor("ended", null, active("2026-12-31"), today), "2026-12-31");
  assert.equal(endDateFor("draft", active(""), active("2026-12-31"), today), "2026-12-31");
});

test("the note warns about days that nobody pays and are covered, and about paid days that are not", () => {
  const at = (ends_on, { invoiced = "", covers_time = true, saved = "" } = {}) =>
    endNote(active(saved, invoiced), { ...active(ends_on), status: "ended", covers_time }, today, fmt);
  // Not invoiced beyond today.
  assert.equal(at("2026-12-31").warn, true);
  assert.match(at("2026-12-31").text, /Choose today/);
  assert.equal(at("2026-12-31", { covers_time: false }).warn, false);
  assert.equal(at(today).warn, false);
  assert.equal(at("2026-06-10", { invoiced: "2026-05-31" }).warn, false);
  // Invoiced through June 30.
  const invoiced = "2026-06-30";
  assert.deepEqual(at(invoiced, { invoiced }), { text: "Labor through this day stays covered. Later labor is billed by the hour.", warn: false });
  assert.equal(at("2026-07-01", { invoiced }).warn, true);
  assert.match(at("2026-07-01", { invoiced }).text, /Choose <2026-06-30>/);
  const early = at(today, { invoiced });
  assert.equal(early.warn, true);
  assert.match(early.text, /covers the days through <2026-06-30>, and no credit is made/);
  assert.match(early.text, /Labor after <2026-06-15> is billed by the hour, although the flat fee covers those days/);
  assert.deepEqual(at(today, { invoiced, covers_time: false }), { text: "No more invoices are made. The last invoice covers the days through <2026-06-30>, and no credit is made.", warn: false });
});

test("without a date, the note says which day the server chooses", () => {
  const without = (saved) => endNote(saved, { ...saved, ends_on: "", status: "ended" }, today, fmt).text;
  assert.match(without(active("")), /ends today/);
  assert.match(without(active("", "2026-06-30")), /ends on <2026-06-30>/);
  assert.match(without(active("2026-12-31", "2026-06-30")), /ends on <2026-06-30>/);
  assert.match(without(active("2026-05-31", "2026-06-30")), /ends on <2026-05-31>/);
  const ended = (ends_on) => ({ ...active(ends_on), status: "ended" });
  assert.match(without(ended("2026-05-31")), /the saved one stays/); // the server keeps it
  assert.match(without(ended("")), /covers no labor/);
  assert.equal(endNote(active(""), active("2026-12-31"), today, fmt), null);
});
