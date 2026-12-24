#!/usr/bin/env node
// Airlock local runtime CLI: judge a call and enforce the verdict in a
// sandbox directory, with a human approval flow for held calls.
//
// Usage:
//   node cli/airlock-run.js run --sandbox DIR [--policy FILE] --call '<json>'
//   node cli/airlock-run.js run --sandbox DIR [--policy FILE] --call-file FILE
//   node cli/airlock-run.js list --sandbox DIR [--json]
//   node cli/airlock-run.js approve --sandbox DIR [--policy FILE] <approval-id>
//   node cli/airlock-run.js deny --sandbox DIR <approval-id>
//   node cli/airlock-run.js audit --sandbox DIR
//
// A call is JSON: { "tool": "send_email", "args": { "to": "...", "body": "..." },
// "labels": ["internal"], "origin": "agent", "destination": "external" }.
// Only tool and args are required; labels are inferred when omitted.
//
// Execution is local and safe only: notes land in sandbox/notes, email in
// sandbox/outbox (never sent), file reads stay inside the sandbox, and
// http.post is a localhost mock recorded in sandbox/http-outbox. Shell and
// other tools are refused even when policy allows them.
//
// Exit codes: 0 executed, approved and executed, human denial recorded, or
// list/audit printed. 1 denied by policy or blocked. 3 held for approval.
// 2 usage error, invalid call JSON, or invalid policy file. An invalid
// policy file always stops the command; it never falls back to defaults.

import { readFileSync } from "node:fs";
import path from "node:path";
import { createAirlockRuntime } from "../runtime/airlock-runtime.js";
import { PolicyConfigError } from "../runtime/policy-config.js";

const USAGE = [
  "Usage:",
  "  node cli/airlock-run.js run --sandbox DIR [--policy FILE] --call '<json>'",
  "  node cli/airlock-run.js run --sandbox DIR [--policy FILE] --call-file FILE",
  "  node cli/airlock-run.js list --sandbox DIR [--json]",
  "  node cli/airlock-run.js approve --sandbox DIR [--policy FILE] <approval-id>",
  "  node cli/airlock-run.js deny --sandbox DIR <approval-id>",
  "  node cli/airlock-run.js audit --sandbox DIR",
  "",
  "Exit 0: executed or decision recorded. Exit 1: denied or blocked.",
  "Exit 3: held for human approval. Exit 2: usage, call, or policy error.",
].join("\n");

function fail(message) {
  process.stderr.write(`airlock-run: ${message}\n`);
  process.exitCode = 2;
}

function parseArgs(argv) {
  const options = { positional: [], json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--sandbox" || arg === "--policy" || arg === "--call" || arg === "--call-file") {
      const value = argv[i + 1];
      if (value === undefined) throw new Error(`${arg} needs a value.\n${USAGE}`);
      options[arg.slice(2).replace("-", "")] = value;
      i += 1;
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown flag ${arg}\n${USAGE}`);
    } else {
      options.positional.push(arg);
    }
  }
  return options;
}

function printResult(result, json) {
  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  const lines = [
    `${result.status.toUpperCase()} ${result.tool} decision=${result.decision} ` +
      `rule=${result.rule} risk=${result.risk} labels=${result.labels.join(",") || "none"}` +
      `${result.labelsInferred ? " (inferred)" : ""}`,
    result.reason,
  ];
  if (result.approvalId !== undefined && result.status === "held") {
    lines.push(`Held as approval ${result.approvalId}. Nothing executed. ` +
      `Approve with: node cli/airlock-run.js approve --sandbox <dir> ${result.approvalId}`);
  }
  if (result.execution) {
    const e = result.execution;
    lines.push(`Executed locally: ${e.path} (${e.bytes} bytes)` +
      `${e.delivered === false ? ", queued in outbox, not delivered" : ""}` +
      `${e.mocked ? ", mocked, no request sent" : ""}.`);
    if (typeof e.content === "string") lines.push("--- file content ---", e.content);
  }
  if (result.error) lines.push(`Error: ${result.error}`);
  process.stdout.write(`${lines.join("\n")}\n`);
}

async function main(argv) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (err) {
    fail(err.message);
    return;
  }
  if (options.help || options.positional.length === 0) {
    process.stdout.write(`${USAGE}\n`);
    if (!options.help) process.exitCode = 2;
    return;
  }
  const [command, ...rest] = options.positional;
  if (!["run", "list", "approve", "deny", "audit"].includes(command)) {
    fail(`unknown command "${command}"\n${USAGE}`);
    return;
  }
  if (!options.sandbox) {
    fail(`--sandbox DIR is required, so safe tools have exactly one directory they may touch.\n${USAGE}`);
    return;
  }

  let runtime;
  try {
    runtime = createAirlockRuntime({
      sandboxDir: options.sandbox,
      policyPath: options.policy || undefined,
    });
  } catch (err) {
    fail(err instanceof PolicyConfigError ? err.message : err.message);
    return;
  }

  try {
    if (command === "run") {
      if (rest.length) {
        fail(`run takes no positional arguments.\n${USAGE}`);
        return;
      }
      let callText = options.call;
      if (!callText && options.callfile) {
        try {
          callText = readFileSync(options.callfile, "utf8");
        } catch (err) {
          fail(`cannot read call file ${options.callfile}: ${err.message}`);
          return;
        }
      }
      if (!callText) {
        fail(`run needs --call '<json>' or --call-file FILE.\n${USAGE}`);
        return;
      }
      let call;
      try {
        call = JSON.parse(callText);
      } catch (err) {
        fail(`call is not valid JSON: ${err.message}`);
        return;
      }
      const result = await runtime.run(call);
      printResult(result, options.json);
      process.exitCode = result.status === "held" ? 3
        : result.executed ? 0 : 1;
      return;
    }

    if (command === "list") {
      const approvals = runtime.listApprovals();
      if (options.json) {
        process.stdout.write(`${JSON.stringify({ approvals }, null, 2)}\n`);
      } else if (approvals.length === 0) {
        process.stdout.write("No calls have been held for approval in this sandbox.\n");
      } else {
        for (const a of approvals) {
          process.stdout.write(
            `#${a.approvalId} ${a.status} ${a.tool} rule=${a.rule} risk=${a.risk} ` +
            `labels=${a.labels.join(",") || "none"}${a.labelsInferred ? " (inferred)" : ""} ` +
            `recipient=${a.recipient || "none"} created=${a.createdAt}\n`);
        }
      }
      process.exitCode = 0;
      return;
    }

    if (command === "approve" || command === "deny") {
      if (rest.length !== 1 || !/^\d+$/.test(rest[0])) {
        fail(`${command} needs exactly one numeric approval id.\n${USAGE}`);
        return;
      }
      const result = command === "approve"
        ? await runtime.approve(Number(rest[0]), { approver: "cli" })
        : await runtime.deny(Number(rest[0]), { approver: "cli" });
      printResult(result, options.json);
      process.exitCode = command === "deny" || result.executed ? 0 : 1;
      return;
    }

    if (command === "audit") {
      const jsonl = path.join(runtime.sandboxDir, "audit", "audit.jsonl");
      const markdown = path.join(runtime.sandboxDir, "audit", "audit.md");
      process.stdout.write(`${runtime.audit.renderMarkdown()}\n`);
      process.stdout.write(`Audit JSONL: ${jsonl}\nAudit Markdown: ${markdown}\n`);
      process.exitCode = 0;
    }
  } catch (err) {
    fail(err.message);
  }
}

await main(process.argv.slice(2));
