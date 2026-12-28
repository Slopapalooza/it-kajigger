// Run with: node --test src/lib/chocoProxy.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { chocoProxyLabel, chocoProxyProblem } from "../pages/automation/policy/chocoProxy.ts";

test("both values or neither", () => {
  for (const ok of [undefined, null, {}, { address: "", port: 0 }, { address: "proxy.example.com", port: 8080 }, { address: "10.0.0.5", port: 65535 }, { address: "fd00::5", port: 1 }]) {
    assert.equal(chocoProxyProblem(ok), null, JSON.stringify(ok));
  }
  assert.match(chocoProxyProblem({ address: "proxy" }), /port too/);
  assert.match(chocoProxyProblem({ port: 8080 }), /address too/);
});

test("a host and a port, and nothing else", () => {
  for (const address of ["http://proxy", "proxy:8080", "user:pw@proxy", "proxy --force", "--force", " proxy", "proxy/x", "10.0.0.300", "1.2.3", "proxy.", "fd00::zz", "a".repeat(64)]) {
    assert.match(chocoProxyProblem({ address, port: 8080 }), /alone/, address);
  }
  for (const port of [-1, 65536, 80.5]) assert.match(chocoProxyProblem({ address: "proxy", port }), /1 to 65535/);
});

test("the label", () => {
  assert.equal(chocoProxyLabel({ address: "proxy", port: 8080 }), "proxy:8080");
  assert.equal(chocoProxyLabel({ address: "fd00::5", port: 8080 }), "[fd00::5]:8080");
  assert.equal(chocoProxyLabel({ address: "", port: 0 }), null);
});
