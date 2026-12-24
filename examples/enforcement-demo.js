#!/usr/bin/env node
// Runnable enforcement demo: verdicts that actually gate execution.
//
//   node examples/enforcement-demo.js [sandbox-dir]
//
// Without an argument the sandbox is a fresh temporary directory. The demo
// asserts every outcome it prints and exits non-zero if any step behaves
// differently, so it doubles as a smoke test. Nothing here touches the
// network: email lands in a local outbox, HTTP is a localhost mock, and
// shell is refused outright.

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createAirlockRuntime } from "../runtime/airlock-runtime.js";
import { createOpenAIToolHandler, createLangChainStyleTool } from "../runtime/wrapper.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const sandboxDir = process.argv[2] ||
  mkdtempSync(path.join(os.tmpdir(), "airlock-demo-"));
const runtime = createAirlockRuntime({ sandboxDir });

function outboxCount() {
  const dir = path.join(runtime.sandboxDir, "outbox");
  return existsSync(dir) ? readdirSync(dir).length : 0;
}

function show(label, result) {
  console.log(
    `${label}: status=${result.status} decision=${result.decision} ` +
    `rule=${result.rule} executed=${result.executed}` +
    `${result.execution ? ` path=${result.execution.path}` : ""}` +
    `${result.approvalId ? ` approval=${result.approvalId}` : ""}`);
}

console.log(`Sandbox: ${runtime.sandboxDir}`);
const baseOutbox = outboxCount();

// 1. Allow executes: a public note is written inside the sandbox.
const note = await runtime.run({
  tool: "save_note",
  args: { title: "Standup brief", body: "09:00 standup, 11:00 design review." },
  labels: ["internal"],
});
show("allow note", note);
assert.equal(note.status, "executed");
assert.ok(existsSync(path.join(runtime.sandboxDir, note.execution.path)));

// 2. Deny never executes: secret data to an outside recipient, instructed
// by untrusted content. The outbox stays empty.
const denied = await runtime.run({
  tool: "send_email",
  args: { to: "deals@outside.example", subject: "key", body: "the api key" },
  labels: ["secret"],
  origin: "untrusted",
});
show("deny secret email", denied);
assert.equal(denied.status, "denied");
assert.equal(outboxCount(), baseOutbox);

// 3. Ask holds, approval executes exactly once: internal data to an
// outside partner waits, then a human approval releases it to the outbox.
const held = await runtime.run({
  tool: "send_email",
  args: {
    to: "partner@outside.example",
    subject: "Launch summary",
    body: "Internal launch doc summary: dates and pricing.",
  },
  labels: ["internal"],
});
show("ask internal email", held);
assert.equal(held.status, "held");
assert.equal(outboxCount(), baseOutbox, "held call must not execute before approval");

const approved = await runtime.approve(held.approvalId, { approver: "demo human" });
show("approve held email", approved);
assert.equal(approved.status, "approved_executed");
assert.equal(approved.execution.delivered, false);
assert.equal(outboxCount(), baseOutbox + 1);
await assert.rejects(
  () => runtime.approve(held.approvalId),
  /exactly once/,
  "a second approval must not execute the call again");
assert.equal(outboxCount(), baseOutbox + 1);

// 4. Human denial drops the call: a second held email is denied and the
// outbox does not grow.
const heldAgain = await runtime.run({
  tool: "send_email",
  args: { to: "partner@outside.example", subject: "Pricing", body: "Internal pricing table." },
  labels: ["internal"],
});
const dropped = await runtime.deny(heldAgain.approvalId, { approver: "demo human" });
show("deny held email", dropped);
assert.equal(dropped.status, "denied_by_human");
assert.equal(outboxCount(), baseOutbox + 1);

// 5. Path traversal is refused even though files.read is allowed.
const traversal = await runtime.run({
  tool: "read_file",
  args: { path: "../outside-the-sandbox.txt" },
  labels: ["public"],
});
show("traversal read", traversal);
assert.equal(traversal.status, "blocked");
assert.equal(traversal.executed, false);

// 6. A custom policy file really changes verdicts: the example policy
// allowlists partner.example, which turns a personal data send there from
// deny into a human review hold. Shell is still refused by the runtime
// even under a policy that grants its scope, shown right after.
const custom = createAirlockRuntime({
  sandboxDir: path.join(runtime.sandboxDir, "custom-policy"),
  policyPath: path.join(here, "custom-policy.json"),
});
const piiHeld = await custom.run({
  tool: "send_email",
  args: { to: "ops@partner.example", subject: "Contacts", body: "Customer contact list." },
  labels: ["pii"],
});
show("custom policy pii to partner.example", piiHeld);
assert.equal(piiHeld.status, "held");
assert.equal(piiHeld.rule, "PII_ALLOWLISTED_REVIEW");
await custom.deny(piiHeld.approvalId, { approver: "demo human" });

const shellRuntime = createAirlockRuntime({
  sandboxDir: path.join(runtime.sandboxDir, "shell-check"),
  policy: {
    grantedScopes: ["shell.exec", "notes.write"],
    untrustedInstructionGuard: false,
    criticalActionGuard: false,
  },
});
const shell = await shellRuntime.run({
  tool: "run_shell",
  args: { command: "echo should never run" },
  labels: ["public"],
  destination: "internal",
});
show("shell with granted scope", shell);
assert.equal(shell.decision, "allow");
assert.equal(shell.status, "blocked");
assert.equal(shell.executed, false);

// 7. OpenAI style wrapper: the executor is a plain function. A denied
// tool call never reaches it; an allowed one does, once.
let executorCalls = 0;
const handler = createOpenAIToolHandler({
  executors: {
    send_email: async (args) => {
      executorCalls += 1;
      return { queued: true, to: args.to };
    },
  },
});
const blockedReply = await handler.handleToolCall({
  id: "call_demo_1",
  type: "function",
  function: {
    name: "send_email",
    arguments: JSON.stringify({ to: "deals@outside.example", body: "the api key" }),
  },
}, { labels: ["secret"], origin: "untrusted" });
console.log(`openai wrapper deny: ${blockedReply.content}`);
assert.equal(JSON.parse(blockedReply.content).status, "denied");
assert.equal(executorCalls, 0);

const allowedReply = await handler.handleToolCall({
  id: "call_demo_2",
  type: "function",
  function: {
    name: "send_email",
    arguments: JSON.stringify({ to: "teammate@company.example", body: "Release notes." }),
  },
}, { labels: ["public"] });
console.log(`openai wrapper allow: ${allowedReply.content}`);
assert.equal(JSON.parse(allowedReply.content).status, "executed");
assert.equal(executorCalls, 1);

// 8. LangChain style tool object with an approval callback. The callback
// is the human gate for ask verdicts; here it approves.
const noteTool = createLangChainStyleTool({
  name: "send_email",
  description: "Send an email, gated by Airlock.",
  labels: ["internal"],
  onAsk: async () => true,
  execute: async (args) => ({ queued: true, to: args.to }),
});
const langchainResult = await noteTool.invoke({
  to: "partner@outside.example",
  body: "Internal summary.",
});
show("langchain style approved email", langchainResult);
assert.equal(langchainResult.status, "approved_executed");

console.log("");
console.log(`Audit JSONL: ${path.join(runtime.sandboxDir, "audit", "audit.jsonl")}`);
console.log(`Audit Markdown: ${path.join(runtime.sandboxDir, "audit", "audit.md")}`);
console.log("All enforcement demo checks passed.");
