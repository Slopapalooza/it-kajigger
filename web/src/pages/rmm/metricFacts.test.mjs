// Tests for metricFacts.ts. Run from web/: node --test src/pages/rmm/*.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { systemVolume } from "./metricFacts.ts";

const volume = (name, total) => ({ name, total, free: 1 });

test("the disk chart's size is that of the volume the server records", () => {
  assert.equal(systemVolume({ volumes: [volume("D:", 4000), volume("c:\\", 500)] }).total, 500);
  assert.equal(systemVolume({ volumes: [volume("/data", 4000), volume("/", 80)] }).total, 80);
  assert.equal(systemVolume({ volumes: [volume("E:", 900), volume("D:", 4000)] }).total, 900, "no system volume: the first");
});

test("no volumes, no size", () => {
  for (const metrics of [null, undefined, {}, { volumes: null }, { volumes: [] }]) assert.equal(systemVolume(metrics), null);
});
