// The translation of Group Policy settings into registry values, against the cases the server's tests check too.
// Run from web/: node --test src/lib/policyTemplates.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  chooseIn, groupPolicyDraftOf, groupPolicyKeys, groupPolicyLabel, groupPolicyProblems, groupPolicySettings, normalizeOptions, pickSetting, registryValues, valueText,
} from "./policyTemplates.ts";

const read = (name) => JSON.parse(readFileSync(new URL(`../../../server/internal/admx/testdata/${name}`, import.meta.url), "utf8"));
const settings = read("settings.json");
const setting = (name) => settings[`Example.Policies.Tools::${name}`];

for (const c of read("cases.json")) {
  test(`server case: ${c.name}`, () => {
    const s = settings[c.policy];
    let options = {};
    if (c.enabled) {
      const n = normalizeOptions(s, c.options ?? {});
      if (c.error) {
        assert.equal(n.errors[c.error.option], c.error.message);
        return;
      }
      assert.deepEqual(n.errors, {});
      if (c.normalized) assert.deepEqual(n.options, c.normalized);
      options = n.options;
    }
    assert.deepEqual(registryValues(s, c.enabled ? "enabled" : "disabled", options), c.values);
  });
}

test("a picked setting starts enabled and says what is missing", () => {
  let e = pickSetting(setting("Everything"), "a");
  assert.equal(e.state, "enabled");
  assert.deepEqual(e.errors, { Mode: "choose a value" });
  assert.deepEqual(e.values, []);
  e = chooseIn(setting("Everything"), e, { options: { ...e.options, Mode: "Mode_High", Minutes: "20" } });
  assert.deepEqual(e.errors, {});
  assert.equal(e.options.Minutes, 20);
  assert.ok(e.values.some((v) => v.name === "ModeExtra" && v.data === 9));
  // A number that is not one stays as typed, with its error.
  const typo = chooseIn(setting("Everything"), e, { options: { ...e.options, Minutes: "2x" } });
  assert.equal(typo.options.Minutes, "2x");
  assert.match(typo.errors.Minutes, /from 5 to 60/);
  // Disabled drops the options from what is saved, and keeps them in the form.
  const off = chooseIn(setting("Everything"), typo, { state: "disabled" });
  assert.deepEqual(off.errors, {});
  assert.equal(chooseIn(setting("Everything"), off, { state: "enabled", options: { ...off.options, Minutes: 30 } }).options.Mode, "Mode_High");
  assert.deepEqual(groupPolicySettings({ hive: "machine", skip_admins: false, policies: [off] }).policies[0].options, {});
});

test("a setting that would change nothing is a problem", () => {
  const e = pickSetting(setting("OnlyList"), "a");
  assert.equal(e.errors[""], "Add at least one entry.");
  assert.match(chooseIn(setting("OnlyList"), e, { state: "disabled" }).errors[""], /sets no registry value/);
  assert.match(groupPolicyProblems({ hive: "machine", skip_admins: false, policies: [e] })["p-a"], /at least one entry/);
});

test("stored settings come back as they were", () => {
  const e = pickSetting(setting("Simple"), "a");
  const stored = groupPolicySettings({ hive: "user", skip_admins: true, policies: [e] });
  let n = 0;
  const d = groupPolicyDraftOf(stored, () => `u${n++}`);
  assert.deepEqual(groupPolicySettings(d), stored);
  assert.deepEqual(groupPolicyProblems(d), {});
  assert.deepEqual(groupPolicyKeys(d), ["registry:hku:software\\policies\\example\\tools|simple"]);
  assert.equal(groupPolicyLabel(stored.policies), "Start the tools with Windows");
  assert.equal(groupPolicyLabel([...stored.policies, {}, {}]), "Start the tools with Windows and 2 more");
});

test("two settings for one value, too many values, and none", () => {
  const a = pickSetting(setting("Simple"), "a");
  assert.match(groupPolicyProblems({ hive: "machine", skip_admins: false, policies: [a, { ...a, uid: "b" }] })["p-b"], /sets the same registry value \(Simple\)/);
  assert.match(groupPolicyProblems({ hive: "machine", skip_admins: false, policies: [] }).policies, /1 to 200/);
  const many = { ...a, values: Array.from({ length: 501 }, (_, i) => ({ path: "SOFTWARE\\X", name: `v${i}`, action: "delete" })) };
  assert.match(groupPolicyProblems({ hive: "machine", skip_admins: false, policies: [many] }).policies, /more than 500/);
});

test("values in words", () => {
  assert.equal(valueText({ path: "S", name: "A", action: "set", type: "dword", data: 0 }), "A = 0");
  assert.equal(valueText({ path: "S", name: "", action: "delete" }), "(Default): deleted");
  assert.equal(valueText({ path: "S", name: "A", action: "set", type: "multi_sz", data: ["x", "y"] }), "A = x; y");
  assert.equal(valueText({ path: "S", name: "A", action: "set", type: "sz", data: "" }), "A = (empty)");
});
