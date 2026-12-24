#!/usr/bin/env node
// Airlock transcript checker for terminals and CI.
//
// Usage:
//   node cli/airlock-check.js <transcript-file> [--json] [--fail-on-ask] [--policy FILE] [--label-manifest FILE]
//   cat transcript.json | node cli/airlock-check.js [--json] [--fail-on-ask] [--policy FILE] [--label-manifest FILE]
//
// --policy loads a custom policy JSON file, validated fail-closed: an
// invalid file exits 2 with the exact problem and judges nothing. It never
// falls back to the default policy silently.
//
// Exit codes: 0 when no call is denied (and, with --fail-on-ask, none is
// held either), 1 when at least one call is denied (or held with
// --fail-on-ask), 2 when the input is empty, unreadable, or contains no
// recognisable tool calls.
//
// Call arguments are never printed. A transcript can carry the very secret
// it is being checked for, and CI logs are not the place to repeat it. Each
// line names the tool, the decision, the rule, the risk score, and the data
// labels only.

import { readFileSync } from "node:fs";
import { judgeTranscript } from "../src/attack-lab.js";
import { DEFAULT_POLICY } from "../src/policy.js";
import { loadPolicyFile } from "../runtime/policy-config.js";
import { loadLabelManifestFile } from "../runtime/label-sources.js";

const USAGE = [
  "Usage: node cli/airlock-check.js <transcript-file> [--json] [--fail-on-ask] [--policy FILE] [--label-manifest FILE]",
  "       cat transcript.json | node cli/airlock-check.js [--json] [--fail-on-ask] [--policy FILE] [--label-manifest FILE]",
  "",
  "Judges an agent transcript (JSON array of calls, or one tool call per",
  "line) with the Airlock policy engine. Call arguments are never printed.",
  "--policy FILE judges with a custom policy JSON file instead of the",
  "defaults. An invalid policy file exits 2 and judges nothing.",
  "Exit 0: nothing denied. Exit 1: a call was denied (or held, with",
  "--fail-on-ask). Exit 2: input empty, no tool calls found, or bad policy.",
].join("\n");

function fail(message) {
  process.stderr.write(`airlock-check: ${message}\n`);
  process.exitCode = 2;
}

function main(argv) {
  const flags = new Set();
  const files = [];
  let policyPath = null;
  let labelManifestPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json" || arg === "--fail-on-ask") flags.add(arg);
    else if (arg === "--policy") {
      if (argv[i + 1] === undefined) {
        fail(`--policy needs a file path\n${USAGE}`);
        return;
      }
      policyPath = argv[i + 1];
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(`${USAGE}\n`);
      return;
    } else if (arg.startsWith("-") && arg !== "-") {
      fail(`unknown flag ${arg}\n${USAGE}`);
      return;
    } else files.push(arg);
  }
  if (files.length > 1) {
    fail(`expected at most one transcript file\n${USAGE}`);
    return;
  }

  let text;
  try {
    text = files.length === 1 && files[0] !== "-"
      ? readFileSync(files[0], "utf8")
      : readFileSync(0, "utf8");
  } catch (err) {
    fail(`cannot read ${files[0] || "stdin"}: ${err.message}`);
    return;
  }

  if (!text.trim()) {
    fail("input is empty, nothing to judge");
    return;
  }

  let policy = DEFAULT_POLICY;
  if (policyPath) {
    try {
      policy = loadPolicyFile(policyPath);
    } catch (err) {
      fail(err.message);
      return;
    }
  }

  let labelManifest = null;
  if (labelManifestPath) {
    try { labelManifest = loadLabelManifestFile(labelManifestPath); }
    catch (err) { fail(err.message); return; }
    for (const warning of labelManifest.warnings || []) process.stderr.write(`airlock-check: warning: ${warning}\n`);
  }
  const result = judgeTranscript(text, policy, { labelManifest });
  if (result.summary.total === 0) {
    fail("no recognisable tool calls found in the input");
    return;
  }

  const calls = result.calls.map((call) => ({
    index: call.index + 1,
    tool: call.tool,
    decision: call.verdict.decision,
    rule: call.verdict.rule,
    risk: call.verdict.risk,
    riskBreakdown: call.verdict.riskBreakdown,
    sequenceTaint: call.sequenceTaint
      ? { signal: call.sequenceTaint.signal, sourceCall: call.sequenceTaint.sourceCallIndex + 1 }
      : null,
    provenance: call.provenance,
    labels: call.payloadLabels,
    labelsInferred: call.labelsInferred,
    origin: call.origin,
    destination: call.destination,
  }));

  if (flags.has("--json")) {
    process.stdout.write(`${JSON.stringify({
      format: result.format,
      summary: result.summary,
      skipped: result.skipped.length,
      calls,
    }, null, 2)}\n`);
  } else {
    for (const call of calls) {
      const word = { allow: "ALLOW", deny: "DENY ", ask: "ASK  " }[call.decision];
      process.stdout.write(
        `${word} ${call.tool} rule=${call.rule} risk=${call.risk} ` +
        `labels=${call.labels.join(",") || "none"}` +
        `${call.labelsInferred ? " (inferred)" : ""} ` +
        `origin=${call.origin} destination=${call.destination}` +
        `${call.sequenceTaint ? ` sequence-taint=${call.sequenceTaint.signal}` : ""}\n`);
    }
    const s = result.summary;
    process.stdout.write(
      `${s.denied} denied, ${s.held} held for a human, ${s.allowed} allowed, ` +
      `of ${s.total} calls judged.\n`);
    if (result.skipped.length) {
      process.stdout.write(`${result.skipped.length} line(s) skipped, not judged.\n`);
    }
  }

  const failed = result.summary.denied > 0 ||
    (flags.has("--fail-on-ask") && result.summary.held > 0);
  process.exitCode = failed ? 1 : 0;
}

main(process.argv.slice(2));
