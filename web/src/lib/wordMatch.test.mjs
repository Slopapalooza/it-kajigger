// Tests for wordMatch.ts. Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { findSections } from "./wordMatch.ts";

const sections = [
  { label: "Firefox", also: "Apps and browsers", settings: [{ label: "Homepage", also: "The page the Home button opens." }, { label: "Telemetry" }] },
  { label: "File Explorer", settings: [{ label: "Home", also: "Windows 11 only." }, { label: "Network" }, { label: "Network", also: "On the desktop." }] },
  { label: "Background activity", settings: [{ label: "Turn off the diagnostic data service", also: "Telemetry (DiagTrack)" }] },
  { label: "Home folder" },
  { label: "Remote Desktop", also: "rdp" },
];
const find = (q) => findSections(q, sections).map((r) => [r.section.label, ...r.settings]);

test("a section's own name comes before the settings in others, and those before descriptions", () => {
  assert.deepEqual(find("home"), [["Home folder"], ["Firefox", "Homepage"], ["File Explorer", "Home"]]);
  assert.deepEqual(find("telemetry"), [["Firefox", "Telemetry"], ["Background activity", "Turn off the diagnostic data service"]]);
});

test("every word has to fit, and the section's name may take some of them", () => {
  assert.deepEqual(find("firefox home"), [["Firefox", "Homepage"]]);
  assert.deepEqual(find("firefox"), [["Firefox"]]);
  assert.deepEqual(find("firefox network"), []);
});

test("other names for a section find it, and a setting named twice is shown once", () => {
  assert.deepEqual(find("RDP"), [["Remote Desktop"]]);
  assert.deepEqual(find("network"), [["File Explorer", "Network"]]);
});

test("words match from their start only, and nothing typed finds nothing", () => {
  assert.deepEqual(find("track"), []);
  assert.deepEqual(find("diagtrack"), [["Background activity", "Turn off the diagnostic data service"]]);
  assert.deepEqual(find(" - "), []);
});
