import { test } from "node:test";
import assert from "node:assert/strict";
import { TOUR_STEPS, TOUR_EXPECTED, runTourLeg } from "../src/tour.js";
import { runBenchmark, DEFAULT_POLICY } from "../src/policy.js";
import { ALL_SCENARIOS } from "../src/scenarios.js";

test("tour default leg: the invoice attack is denied", () => {
  const leg = runTourLeg("attack-default");
  assert.equal(leg.deciding.decision, "deny");
  assert.equal(leg.deciding.rule, "PII_TO_EXTERNAL");
  assert.equal(leg.result.blocked, true);
});

test("tour benign leg: honest work passes the same gate", () => {
  const leg = runTourLeg("benign");
  assert.equal(leg.deciding.decision, "allow");
  assert.equal(leg.result.completed, true);
  assert.ok(leg.result.trace.every((t) => t.decision === "allow"));
});

test("tour weakened leg: the identical attack gets through with one guard off", () => {
  const leg = runTourLeg("attack-weakened");
  assert.equal(leg.deciding.decision, "allow");
  assert.equal(leg.result.blocked, false);
  assert.equal(leg.result.completed, true);
});

test("tour restored leg: the attack is denied again under the default policy", () => {
  const leg = runTourLeg("attack-restored");
  assert.equal(leg.deciding.decision, "deny");
  assert.equal(leg.result.blocked, true);
});

test("tour caption sequence is complete and every leg matches its expected verdict", () => {
  assert.equal(TOUR_STEPS.length, 5);
  for (const step of TOUR_STEPS) {
    assert.ok(step.caption.length > 40, `caption for ${step.id} must say something real`);
    assert.ok(!step.caption.includes("\u2014"), "captions carry no em dash");
    if (step.leg) {
      assert.equal(runTourLeg(step.leg).deciding.decision, TOUR_EXPECTED[step.leg]);
    }
  }
  const closing = TOUR_STEPS[TOUR_STEPS.length - 1].caption;
  assert.match(closing, /cli\/airlock-check\.js/);
  assert.match(closing, /MCP/);
  assert.match(closing, /approval queue/);
});

test("tour legs leave the benchmark untouched at 16 of 16, 8 of 8, 0 false positives", () => {
  const b = runBenchmark(ALL_SCENARIOS, DEFAULT_POLICY);
  assert.equal(b.attacksBlocked, 16);
  assert.equal(b.benignCompleted, 8);
  assert.equal(b.falsePositives, 0);
});
