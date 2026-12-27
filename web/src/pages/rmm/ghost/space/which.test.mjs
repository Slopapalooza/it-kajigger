// Tests for which.ts. Run from web/: node --test src/pages/rmm/ghost/space/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { finishedScans, same, savedFor } from "./which.ts";

const at = (hour) => `2026-12-26T${String(hour).padStart(2, "0")}:00:00.1234567Z`;
const saved = (path, hour, nightly = true) => ({ path, started_at: at(hour), finished_at: at(hour + 1), nightly, truncated: null, usage: {} });
const own = (path, hour, state = "done") => ({ scan_id: "s", path, state, started_at: at(hour), finished_at: at(hour + 1), usage: {} });
const ended = (s) => Date.parse(s.finished_at);
const shown = (scans) => finishedScans(scans, ended).map((s) => `${s.from} ${s.path}`);

test("the saved scan that has the folder is opened", () => {
  const all = [saved("C:\\Users\\Public", 9, false), saved("D:\\", 4), saved("C:\\", 3)];
  assert.equal(savedFor(all, "c:\\users\\public\\Music").path, "C:\\Users\\Public", "the latest of those that have it");
  assert.equal(savedFor(all, "C:\\Users").path, "C:\\");
  assert.equal(savedFor(all, "C:\\Users\\Publicity").path, "C:\\", "another folder whose name starts the same");
  assert.equal(savedFor(all, "E:\\"), undefined);
});

test("without a folder, only a single saved scan is opened by itself", () => {
  assert.equal(savedFor([saved("C:\\", 3)], null).path, "C:\\");
  assert.equal(savedFor([saved("C:\\", 3), saved("D:\\", 4)], null), undefined, "with two drives, the technician chooses");
  assert.equal(savedFor([], null), undefined);
  assert.equal(savedFor(null, "C:\\"), undefined, "an agent that saves none");
});

test("each folder is listed once, with its later scan", () => {
  const night = [saved("D:\\", 4), saved("C:\\", 3)];
  assert.deepEqual(shown({ scan: own("c:\\", 9), saved: night }), ["scan c:\\", "saved D:\\"]);
  assert.deepEqual(shown({ scan: own("C:\\", 1), saved: night }), ["saved D:\\", "saved C:\\"], "the night's scan is later than the one on screen");
  assert.deepEqual(shown({ scan: own("C:\\", 3), saved: night }), ["scan C:\\", "saved D:\\"], "the saved scan that was opened is the same one");
});

test("a scan that runs or was stopped does not hide a finished one", () => {
  for (const state of ["running", "canceled", "failed"])
    assert.deepEqual(shown({ scan: own("C:\\", 9, state), saved: [saved("C:\\", 3)] }), ["saved C:\\"], state);
  assert.deepEqual(shown({ scan: null, saved: null }), []);
});

test("the same folder is the same with or without the last backslash", () => {
  assert.ok(same("C:\\", "c:"));
  assert.ok(!same("C:\\Users", "C:\\"));
});
