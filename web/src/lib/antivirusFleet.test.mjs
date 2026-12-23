// The Antivirus page and the compliance check say the same about a made-up fleet. The server's test checks its answers against
// the same file. Run from web/: node --test src/lib/antivirusFleet.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { overdueText, protectionProblems, protectionState } from "./antivirusFacts.ts";

const fleet = JSON.parse(readFileSync(new URL("../../../server/internal/rmm/testdata/av_fleet.json", import.meta.url), "utf8"));
const COMPLIANCE = { protected: "pass", problem: "fail", unknown: "unknown", other: "unknown" };

test("the page shows a device as protected only when it passes, and as a problem only when it fails", () => {
  assert.ok(fleet.length > 20);
  for (const c of fleet) {
    const { status = null, status_error, other_products = null } = c.device.av ?? {};
    const old = c.device.due < 0 && !c.known ? overdueText(c.state, "Dec 1") : null;
    // The same with a policy that manages Microsoft Defender.
    for (const defender_managed of [false, true]) {
      const row = { status, status_error, other_products, defender_managed, active_threats: 0, av_report_overdue: c.device.due < 0, av_known_product: c.known };
      assert.equal(protectionState(row, protectionProblems(row, old).length > 0), c.page, `${c.name}, managed: ${defender_managed}`);
    }
    assert.equal(COMPLIANCE[c.page], c.compliance, c.name);
  }
});
