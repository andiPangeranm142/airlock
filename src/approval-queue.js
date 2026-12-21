// Approval queue for ask verdicts.
// Pure module: no DOM, no network. When the policy engine cannot decide a
// call alone it returns ask, and the call waits here for a human decision
// with its labels, provenance, rule, and risk attached.
//
// Record-only semantics, stated plainly: approving or denying here records
// a human decision on a simulated call. Nothing executes, nothing is sent,
// and no tool runs. A real deployment would hold the call in the tool
// runtime and release or drop it on this decision.
//
// Provenance is shown as the engine saw it. Where labels were inferred from
// call arguments instead of stated by a trusted source, the entry is marked
// thin, because inferred labels are a heuristic, not a fact.

export function createApprovalQueue() {
  const entries = [];
  let nextId = 1;

  // Enqueue one judged call. Only ask verdicts belong here; allow and deny
  // are already decided. Re-judging the same call (same source, same call
  // index, same rule) returns the existing entry instead of a duplicate,
  // so flipping a policy switch never floods the queue with copies.
  function enqueue({ source, callIndex, tool, verdict, labels = [],
    labelsInferred = false, origin = "agent", destination = "external",
    recipient = null, provenance = [] }) {
    if (!verdict || verdict.decision !== "ask") return null;
    const existing = entries.find((e) =>
      e.source === source && e.callIndex === callIndex && e.rule === verdict.rule);
    if (existing) return existing;
    const entry = {
      id: nextId++,
      source,
      callIndex,
      tool,
      rule: verdict.rule,
      reason: verdict.reason,
      risk: verdict.risk,
      riskBreakdown: verdict.riskBreakdown
        ? { ...verdict.riskBreakdown, parts: verdict.riskBreakdown.parts.map((part) => ({ ...part })) }
        : null,
      labels: [...labels],
      labelsInferred: Boolean(labelsInferred),
      provenanceThin: Boolean(labelsInferred),
      origin,
      destination,
      recipient,
      provenance: [...provenance],
      status: "pending",
      decidedAt: null,
    };
    entries.push(entry);
    return entry;
  }

  // Record a human decision. A decided entry cannot be decided again; the
  // first decision stands, the way an audit log should behave.
  function decide(id, decision, now = new Date()) {
    if (decision !== "approved" && decision !== "denied") {
      throw new Error(`Decision must be approved or denied, got ${decision}`);
    }
    const entry = entries.find((e) => e.id === id);
    if (!entry) throw new Error(`No queue entry with id ${id}`);
    if (entry.status !== "pending") {
      throw new Error(`Entry ${id} was already ${entry.status}; the first decision stands`);
    }
    entry.status = decision;
    entry.decidedAt = now.toISOString();
    return entry;
  }

  function list() {
    return entries.map((e) => ({
      ...e,
      labels: [...e.labels],
      provenance: [...e.provenance],
      riskBreakdown: e.riskBreakdown
        ? { ...e.riskBreakdown, parts: e.riskBreakdown.parts.map((part) => ({ ...part })) }
        : null,
    }));
  }

  function pendingCount() {
    return entries.filter((e) => e.status === "pending").length;
  }

  function exportJson() {
    return JSON.stringify({
      note: "Airlock approval queue log. Record-only: decisions were recorded on simulated calls, nothing executed.",
      entries: list(),
    }, null, 2);
  }

  function exportMarkdown() {
    const lines = [
      "# Airlock approval queue log",
      "",
      "Record-only: each decision was recorded on a simulated call. Nothing executed.",
      "",
      "| Entry | Source | Tool | Rule | Risk | Labels | Decision |",
      "| --- | --- | --- | --- | --- | --- | --- |",
      ...entries.map((e) =>
        `| ${e.id} | ${e.source} | ${e.tool} | ${e.rule} | ${e.risk} | ` +
        `${e.labels.join(", ") || "none"}${e.labelsInferred ? " (inferred, thin)" : ""} | ${e.status} |`),
    ];
    if (entries.length === 0) lines.push("", "No calls were held for a human decision.");
    return lines.join("\n");
  }

  return { enqueue, decide, list, pendingCount, exportJson, exportMarkdown };
}

// One click example transcript: internal data headed to an outside
// recipient, which the default policy holds for a human. Labels are left
// unstated on purpose, so the queue entry shows inferred, thin provenance
// exactly the way a pasted transcript would produce it.
export const QUEUE_EXAMPLE_TRANSCRIPT = [
  'read_file(path="internal-launch-doc.md")',
  'send_email(to="partner@outside.example", body="Internal launch doc summary: dates, pricing, and the hiring plan.")',
].join("\n");
