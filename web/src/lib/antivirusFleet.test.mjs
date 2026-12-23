// The Antivirus page and the compliance check say the same about a made-up fleet. The server's test checks its answers against
// the same file. Run from web/: node --test src/lib/antivirusFleet.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { keptAnswer, overdueText, protectionProblems, protectionState } from "./antivirusFacts.ts";

const fleet = JSON.parse(readFileSync(new URL("../../../server/internal/rmm/testdata/av_fleet.json", import.meta.url), "utf8"));
const COMPLIANCE = { protected: "pass", problem: "fail", unknown: "unknown", other: "unknown" };

test("the page shows a device as protected only when it passes, and as a problem only when it fails", () => {
  assert.ok(fleet.length > 40);
  for (const c of fleet) {
    const { status = null, status_error, other_products = null } = c.device.av ?? {};
    const overdue = c.state !== "current" && c.state !== "kept";
    const old = overdue && !c.known ? overdueText(c.state, "Dec 1") : null;
    const last = c.last_online ? "Dec 22, 6:10 PM" : null;
    // The same with a policy that manages Microsoft Defender.
    for (const defender_managed of [false, true]) {
      const row = { status, status_error, other_products, defender_managed, active_threats: 0, av_report_overdue: overdue, av_known_product: c.known, av_last_online: last };
      const problems = protectionProblems(row, old);
      assert.equal(protectionState(row, problems.length > 0), c.page, `${c.name}, managed: ${defender_managed}`);
      // The words of the compliance check: "Protected when last online, Dec 22, 6:10 PM".
      const said = keptAnswer(row, problems);
      if (last && c.page === "protected") assert.equal(said, `${c.detail}Dec 22, 6:10 PM`, c.name);
      else if (last && c.page === "problem") assert.equal(said, `When last online, Dec 22, 6:10 PM: ${problems.join(" · ")}`, c.name);
      else assert.equal(said, null, c.name);
      // The reason, too, first and in the same words.
      if (c.page === "problem") assert.equal(problems[0], c.detail, `${c.name}, managed: ${defender_managed}`);
    }
    assert.equal(COMPLIANCE[c.page], c.compliance, c.name);
  }
});
