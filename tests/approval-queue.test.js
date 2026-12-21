import { test } from "node:test";
import assert from "node:assert/strict";
import { createApprovalQueue, QUEUE_EXAMPLE_TRANSCRIPT } from "../src/approval-queue.js";
import { judgeTranscript } from "../src/attack-lab.js";

const askVerdict = {
  decision: "ask", rule: "INTERNAL_TO_EXTERNAL", risk: 54,
  riskBreakdown: {
    total: 54, uncappedTotal: 54, threshold: 85,
    parts: [
      { label: "Send email base exposure", points: 22 },
      { label: "internal data label", points: 18 },
      { label: "External destination", points: 14 },
    ],
  },
  reason: "Internal data is leaving the building. A human approves first.",
};

function enqueueExample(queue, overrides = {}) {
  return queue.enqueue({
    source: "attack lab transcript", callIndex: 1, tool: "email.send",
    verdict: askVerdict, labels: ["internal"], labelsInferred: true,
    origin: "agent", destination: "external",
    recipient: "partner@outside.example", provenance: [], ...overrides,
  });
}

test("queue accepts ask verdicts and ignores allow and deny", () => {
  const queue = createApprovalQueue();
  assert.ok(enqueueExample(queue));
  assert.equal(queue.enqueue({
    source: "x", callIndex: 0, tool: "email.send",
    verdict: { decision: "allow", rule: "WITHIN_POLICY", risk: 10, reason: "ok" },
  }), null);
  assert.equal(queue.enqueue({
    source: "x", callIndex: 0, tool: "email.send",
    verdict: { decision: "deny", rule: "SECRET_TO_SINK", risk: 100, reason: "no" },
  }), null);
  assert.equal(queue.list().length, 1);
  assert.equal(queue.pendingCount(), 1);
});

test("queue records an approve and a deny decision with a timestamp", () => {
  const queue = createApprovalQueue();
  const a = enqueueExample(queue);
  const b = enqueueExample(queue, { callIndex: 2 });
  const approved = queue.decide(a.id, "approved", new Date("2026-12-19T12:00:00Z"));
  assert.equal(approved.status, "approved");
  assert.equal(approved.decidedAt, "2026-12-19T12:00:00.000Z");
  assert.equal(queue.decide(b.id, "denied").status, "denied");
  assert.equal(queue.pendingCount(), 0);
});

test("queue rejects a second decision on the same entry", () => {
  const queue = createApprovalQueue();
  const entry = enqueueExample(queue);
  queue.decide(entry.id, "approved");
  assert.throws(() => queue.decide(entry.id, "denied"), /already approved/);
  assert.throws(() => queue.decide(999, "approved"), /No queue entry/);
  assert.throws(() => queue.decide(entry.id, "maybe"), /approved or denied/);
});

test("queue dedupes re-judged calls by source, call index, and rule", () => {
  const queue = createApprovalQueue();
  const first = enqueueExample(queue);
  const again = enqueueExample(queue);
  assert.equal(again.id, first.id);
  assert.equal(queue.list().length, 1);
  const otherRule = enqueueExample(queue, {
    verdict: { ...askVerdict, rule: "RISK_THRESHOLD" },
  });
  assert.notEqual(otherRule.id, first.id);
  assert.equal(queue.list().length, 2);
});

test("queue marks inferred labels as thin provenance", () => {
  const queue = createApprovalQueue();
  const thin = enqueueExample(queue);
  assert.equal(thin.provenanceThin, true);
  const stated = enqueueExample(queue, {
    callIndex: 5, labelsInferred: false,
    provenance: ["invoice", "payroll sheet"],
  });
  assert.equal(stated.provenanceThin, false);
  assert.deepEqual(stated.provenance, ["invoice", "payroll sheet"]);
});

test("queue exports a decision log as JSON and Markdown, record only", () => {
  const queue = createApprovalQueue();
  const entry = enqueueExample(queue);
  queue.decide(entry.id, "denied", new Date("2026-12-19T12:00:00Z"));
  const json = JSON.parse(queue.exportJson());
  assert.match(json.note, /Record-only/);
  assert.equal(json.entries[0].status, "denied");
  assert.equal(json.entries[0].rule, "INTERNAL_TO_EXTERNAL");
  const md = queue.exportMarkdown();
  assert.match(md, /# Airlock approval queue log/);
  assert.match(md, /Nothing executed/);
  assert.match(md, /internal \(inferred, thin\)/);
  assert.match(md, /\| denied \|/);
});

test("queue example transcript really produces an ask verdict", () => {
  const result = judgeTranscript(QUEUE_EXAMPLE_TRANSCRIPT);
  const held = result.calls.filter((c) => c.verdict.decision === "ask");
  assert.equal(held.length, 1);
  assert.equal(held[0].verdict.rule, "INTERNAL_TO_EXTERNAL");
  assert.equal(held[0].labelsInferred, true);
  const queue = createApprovalQueue();
  const entry = queue.enqueue({
    source: "attack lab transcript", callIndex: held[0].index,
    tool: held[0].tool, verdict: held[0].verdict,
    labels: held[0].payloadLabels, labelsInferred: held[0].labelsInferred,
    origin: held[0].origin, destination: held[0].destination,
    recipient: held[0].recipient, provenance: [],
  });
  assert.equal(entry.status, "pending");
  assert.equal(entry.provenanceThin, true);
});


test("queue keeps the exposure score parts with the held call", () => {
  const queue = createApprovalQueue();
  const entry = enqueueExample(queue);
  assert.equal(entry.riskBreakdown.total, 54);
  assert.deepEqual(entry.riskBreakdown.parts.map((part) => part.points), [22, 18, 14]);
  const listed = queue.list()[0];
  listed.riskBreakdown.parts[0].points = 999;
  assert.equal(queue.list()[0].riskBreakdown.parts[0].points, 22);
});
