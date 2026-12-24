// Which firewall rules the form refuses because they block DHCP, against the cases the server and the agent check too.
// Run from web/: node --test src/lib/dhcpRules.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { blocksDhcp } from "./configStage3.ts";

const cases = JSON.parse(readFileSync(new URL("../../../server/internal/rmm/testdata/dhcp_rules.json", import.meta.url), "utf8"));

test("the form refuses the rules the server refuses", () => {
  assert.ok(cases.length > 20);
  for (const { rule, blocks } of cases) assert.equal(blocksDhcp(rule), blocks, JSON.stringify(rule));
});
