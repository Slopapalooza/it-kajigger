// Tests for firefoxPolicies.ts. Run from web/: node --test src/lib/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { blankOther, cleanName, extensionProblem, FIREFOX, firefoxDraftOf, firefoxPolicies, firefoxProblems } from "./firefoxPolicies.ts";

let n = 0;
const uid = () => `u${n++}`;
const read = (policies) => firefoxDraftOf({ policies }, uid);
const on = (value, changeable = false) => ({ value, changeable });
const sorted = (l) => [...l].sort((a, b) => a.name.localeCompare(b.name));

const everything = {
  curated: {
    homepage: on("https://intranet.example", true), start_page: on("homepage-locked"), new_tab: on("false"),
    install_extensions: on(["uBlock0@raymondhill.net", "{446900e4-71c2-419f-a6a7-df9c091e268b};https://files.example/bw.xpi"]),
    block_extensions: on(["*"]), allow_extensions: on(["a@b"]), save_logins: on(false), accounts_off: on(true), private_windows: on("1"),
    telemetry_off: on(true), dev_tools_off: on(true), about_config_off: on(true), popups: on(true), notifications: on(true),
  },
  other: [],
};

test("every setting is stored and read back the same, with nothing left over", () => {
  assert.deepEqual(Object.keys(everything.curated).sort(), FIREFOX.map((x) => x.key).sort());
  assert.deepEqual(firefoxProblems(everything), {});
  const back = read(firefoxPolicies(everything));
  assert.deepEqual(back, everything);
});

test("blocking notifications also covers websites a user allowed before", () => {
  assert.deepEqual(firefoxPolicies({ curated: { notifications: on(true) }, other: [] }), [
    { name: "Permissions\\Notifications\\BlockNewRequests", value: true },
    { name: "Permissions\\Notifications\\Locked", value: true },
    { name: "Preferences", value: { "dom.webnotifications.enabled": { Status: "locked", Value: false } } },
  ]);
});

test("other preferences are written together with the one for notifications, and split again when read", () => {
  const prefs = { "browser.tabs.warnOnClose": { Value: true } };
  const d = { curated: { notifications: on(true) }, other: [{ ...blankOther("p"), name: "Preferences", type: "json", text: JSON.stringify(prefs) }] };
  assert.deepEqual(firefoxProblems(d), {});
  const stored = firefoxPolicies(d);
  assert.equal(stored.filter((p) => p.name === "Preferences").length, 1);
  const back = read(stored);
  assert.ok(back.curated.notifications);
  assert.equal(back.other.length, 1);
  assert.deepEqual(JSON.parse(back.other[0].text), prefs);
  d.other[0].text = '{"dom.webnotifications.enabled": {"Value": true}}';
  assert.match(firefoxProblems(d)["oth-p"], /already sets/);
});

test("what the form does not recognize stays as it is", () => {
  const stored = [
    { name: "ExtensionSettings", value: { "*": { installation_mode: "blocked", blocked_install_message: "Ask IT" } } },
    { name: "PopupBlocking\\Default", value: false }, { name: "PopupBlocking\\Locked", value: true },
    { name: "Permissions\\Notifications\\BlockNewRequests", value: true }, { name: "Permissions\\Notifications\\Allow", value: ["https://app.example"] },
    { name: "PrivateBrowsingModeAvailability", value: 7 }, { name: "Homepage\\Additional", value: ["https://b.example"] },
    { name: "ManagedBookmarks", value: [{ toplevel_name: "Acme" }] },
  ];
  const d = read(stored);
  assert.deepEqual(d.curated, {});
  assert.deepEqual(firefoxProblems(d), {});
  assert.deepEqual(sorted(firefoxPolicies(d)), sorted(stored));
});

test("1 and 0 count as true and false", () => {
  const d = read([{ name: "DisableTelemetry", value: 1 }, { name: "homepage\\url", value: "https://a" }, { name: "Homepage\\Locked", value: 1 }]);
  assert.deepEqual(d, { curated: { homepage: on("https://a", false), telemetry_off: on(true) }, other: [] });
});

test("names and values are checked as the server checks them", () => {
  const problem = (o, curated = {}) => firefoxProblems({ curated, other: [{ ...blankOther("x"), ...o }] })["oth-x"];
  assert.equal(problem({ name: "DisableFirefoxStudies" }), undefined);
  for (const name of ["", "Home page", "Homepage\\", "\\Homepage", "A\\B\\C\\D\\E", "PopupBlocking\\Allow\\1"]) assert.match(problem({ name }), /policy name/, name);
  assert.match(problem({ name: "DisableTelemetry" }, { telemetry_off: on(true) }), /already sets/);
  assert.match(problem({ name: "Homepage", type: "json", text: "{}" }, { homepage: on("https://a") }), /not both/);
  assert.match(problem({ name: "A", type: "json", text: "{" }), /valid JSON/);
  assert.match(problem({ name: "A", type: "json", text: "[]" }), /JSON object/);
  assert.match(problem({ name: "A", type: "json", text: '{"a": 1.5}' }), /whole numbers/);
  assert.match(problem({ name: "A", type: "json", text: `${'{"a":'.repeat(11)}1${"}".repeat(11)}` }), /10 levels/);
  assert.match(problem({ name: "A", type: "number", text: "4294967296" }), /whole number/);
  assert.match(problem({ name: "A", type: "list" }), /at least one/);
  assert.match(firefoxProblems({ curated: {}, other: [] }).policies, /at least one/);
});

test("extensions: Firefox IDs only, each in one list", () => {
  assert.equal(extensionProblem("install", "uBlock0@raymondhill.net"), null);
  assert.equal(extensionProblem("block", "*"), null);
  assert.ok(extensionProblem("allow", "*"));
  assert.match(extensionProblem("install", "aapbdbdomjkkjkaonfhkkikfgjllcleb"), /Chrome or Edge/);
  assert.match(extensionProblem("install", "a@b;http://files.example/a.xpi"), /https/);
  const twice = firefoxProblems({ curated: { install_extensions: on(["a@b"]), block_extensions: on(["A@B"]) }, other: [] });
  assert.match(twice["cur-block_extensions"], /Keep it in one list/);
});

test("a name pasted from Mozilla's list loses the key in front", () => {
  assert.equal(cleanName("Software\\Policies\\Mozilla\\Firefox\\Homepage\\URL"), "Homepage\\URL");
  assert.equal(cleanName("Homepage\\URL"), "Homepage\\URL");
});
