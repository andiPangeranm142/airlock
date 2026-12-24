// Append-only audit log for the local Airlock runtime.
//
// Two views of the same events:
// - JSONL: one JSON object per line, appended as events happen, so the log
//   survives across CLI invocations and can be read by other tools.
// - Markdown: regenerated from the full event list after every event, for
//   humans.
//
// Events never carry call arguments. A held or denied call can contain the
// very secret it was stopped for, and an audit log is not the place to
// repeat it. Events record the tool, decision, rule, risk, labels, origin,
// destination, recipient domain, and outcome only.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

function cell(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function renderAuditMarkdown(events) {
  const lines = [
    "# Airlock runtime audit log",
    "",
    "Every judged call and every human decision, in order. Call arguments are",
    "never recorded here, only the tool, verdict, rule, risk, labels, and outcome.",
    "",
    "| Time (UTC) | Event | Tool | Decision | Rule | Risk | Labels | Outcome | Approval |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const event of events) {
    lines.push(
      `| ${cell(event.at)} | ${cell(event.type)} | ${cell(event.tool)} | ` +
      `${cell(event.decision)} | ${cell(event.rule)} | ${cell(event.risk)} | ` +
      `${cell((event.labels || []).join(", ") || "none")} | ${cell(event.outcome)} | ` +
      `${cell(event.approvalId ?? "")} |`);
  }
  if (events.length === 0) lines.push("", "No calls have been judged yet.");
  lines.push("");
  return lines.join("\n");
}

// Create an audit log writing to the given paths. Either path may be null
// to keep that view in memory only. Existing JSONL events are loaded so the
// Markdown view and event numbering continue across processes. A corrupt
// existing log is an error: silently starting over would erase history.
export function createAuditLog({ jsonlPath = null, markdownPath = null, now = () => new Date() } = {}) {
  let events = [];
  let nextSeq = 1;

  // Re-read the JSONL file so an instance created before another process
  // wrote events still numbers and renders the full history, instead of
  // colliding sequence numbers or overwriting the Markdown view with a
  // stale subset.
  function refresh() {
    if (!jsonlPath || !existsSync(jsonlPath)) return;
    const loaded = [];
    readFileSync(jsonlPath, "utf8").split(/\r?\n/).forEach((line, index) => {
      if (!line.trim()) return;
      try {
        loaded.push(JSON.parse(line));
      } catch {
        throw new Error(
          `Audit log ${jsonlPath} line ${index + 1} is not valid JSON. ` +
          `Refusing to continue on a corrupt audit history.`);
      }
    });
    events = loaded;
    nextSeq = events.reduce((max, e) => Math.max(max, Number(e.seq) || 0), 0) + 1;
  }
  refresh();

  function writeMarkdown() {
    if (!markdownPath) return;
    mkdirSync(path.dirname(markdownPath), { recursive: true });
    writeFileSync(markdownPath, renderAuditMarkdown(events), "utf8");
  }

  function record(event) {
    refresh();
    const entry = { seq: nextSeq++, at: now().toISOString(), ...event };
    events.push(entry);
    if (jsonlPath) {
      mkdirSync(path.dirname(jsonlPath), { recursive: true });
      appendFileSync(jsonlPath, `${JSON.stringify(entry)}\n`, "utf8");
    }
    writeMarkdown();
    return entry;
  }

  return {
    record,
    list: () => {
      refresh();
      return events.map((e) => ({ ...e, labels: [...(e.labels || [])] }));
    },
    renderMarkdown: () => {
      refresh();
      return renderAuditMarkdown(events);
    },
    jsonlPath,
    markdownPath,
  };
}
