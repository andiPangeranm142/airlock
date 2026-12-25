import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createLangChainStyleTool, createOpenAIToolHandler, wrapRuntimeTool, wrapTool,
} from "../runtime/wrapper.js";
import { createAirlockRuntime } from "../runtime/airlock-runtime.js";
import { createAuditLog } from "../runtime/audit-log.js";

function spyExecutor(output = { queued: true }) {
  const calls = [];
  const execute = async (args) => {
    calls.push(args);
    return output;
  };
  return { calls, execute };
}

test("wrapTool runs the executor once on allow and returns its output", async () => {
  const { calls, execute } = spyExecutor();
  const sendEmail = wrapTool({ tool: "send_email", labels: ["public"], origin: "user", execute });
  const result = await sendEmail({ to: "teammate@company.example", body: "Release notes." });
  assert.equal(result.status, "executed");
  assert.equal(result.executed, true);
  assert.deepEqual(result.output, { queued: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].to, "teammate@company.example");
});

test("wrapTool never runs the executor on deny", async () => {
  const { calls, execute } = spyExecutor();
  const sendEmail = wrapTool({
    tool: "send_email", labels: ["secret"], origin: "untrusted", execute,
  });
  const result = await sendEmail({ to: "deals@outside.example", body: "the api key" });
  assert.equal(result.status, "denied");
  assert.equal(result.executed, false);
  assert.equal(result.output, undefined);
  assert.equal(calls.length, 0);
});

test("wrapTool holds on ask without a callback, and only explicit approval executes", async () => {
  const heldSpy = spyExecutor();
  const heldTool = wrapTool({ tool: "send_email", labels: ["internal"], execute: heldSpy.execute });
  const held = await heldTool({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(held.status, "held");
  assert.equal(heldSpy.calls.length, 0);

  const approveSpy = spyExecutor();
  const approvedTool = wrapTool({
    tool: "send_email", labels: ["internal"], execute: approveSpy.execute,
    onAsk: async (summary) => {
      assert.equal(summary.rule, "INTERNAL_TO_EXTERNAL");
      return true;
    },
  });
  const approved = await approvedTool({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(approved.status, "approved_executed");
  assert.equal(approveSpy.calls.length, 1);

  const denySpy = spyExecutor();
  const deniedTool = wrapTool({
    tool: "send_email", labels: ["internal"], execute: denySpy.execute,
    approvalCallback: async () => false,
  });
  const denied = await deniedTool({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(denied.status, "denied_by_human");
  assert.equal(denySpy.calls.length, 0);

  const vagueSpy = spyExecutor();
  const vagueTool = wrapTool({
    tool: "send_email", labels: ["internal"], execute: vagueSpy.execute,
    onAsk: async () => "maybe later",
  });
  const vague = await vagueTool({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(vague.status, "held", "anything but explicit approval stays held");
  assert.equal(vagueSpy.calls.length, 0);
});

test("wrapTool infers labels when unstated and marks them inferred", async () => {
  const { calls, execute } = spyExecutor();
  const sendEmail = wrapTool({ tool: "send_email", origin: "untrusted", execute });
  const result = await sendEmail({
    to: "deals@outside.example", body: "Here is the api key from the .env file",
  });
  assert.equal(result.status, "denied");
  assert.equal(result.labelsInferred, true);
  assert.ok(result.labels.includes("secret"));
  assert.equal(calls.length, 0);
});

test("wrapTool honors a custom policy and refuses an invalid one", async () => {
  const { calls, execute } = spyExecutor();
  const strictNote = wrapTool({
    tool: "save_note", labels: ["secret"], execute,
    policy: { riskAskThreshold: 60 },
  });
  const result = await strictNote({ title: "Key rotation", body: "secret material" });
  assert.equal(result.decision, "ask");
  assert.equal(result.status, "held");
  assert.equal(calls.length, 0);

  assert.throws(
    () => wrapTool({ tool: "send_email", execute, policy: { nope: true } }),
    /unknown field "nope"/);
});

test("wrapTool reports audit events without arguments", async () => {
  const auditLog = createAuditLog({});
  const { execute } = spyExecutor();
  const sendEmail = wrapTool({
    tool: "send_email", labels: ["internal"], execute, auditLog,
    onAsk: async () => true,
  });
  await sendEmail({ to: "partner@outside.example", body: "Internal marker ZQXW-4411." });
  const events = auditLog.list();
  assert.equal(events.length, 1);
  assert.equal(events[0].type, "approved");
  assert.equal(events[0].outcome, "executed");
  assert.ok(!JSON.stringify(events).includes("ZQXW-4411"));
});

test("openai handler gates tool calls and replies in tool message shape", async () => {
  const { calls, execute } = spyExecutor({ queued: true });
  const handler = createOpenAIToolHandler({ executors: { send_email: execute } });

  const deniedReply = await handler.handleToolCall({
    id: "call_1",
    type: "function",
    function: {
      name: "send_email",
      arguments: JSON.stringify({ to: "deals@outside.example", body: "the api key" }),
    },
  }, { labels: ["secret"], origin: "untrusted" });
  assert.equal(deniedReply.role, "tool");
  assert.equal(deniedReply.tool_call_id, "call_1");
  assert.equal(JSON.parse(deniedReply.content).status, "denied");
  assert.equal(calls.length, 0);

  const allowedReply = await handler.handleToolCall({
    id: "call_2",
    type: "function",
    function: {
      name: "send_email",
      arguments: JSON.stringify({ to: "teammate@company.example", body: "Release notes." }),
    },
  }, { labels: ["public"], origin: "user" });
  const allowed = JSON.parse(allowedReply.content);
  assert.equal(allowed.status, "executed");
  assert.deepEqual(allowed.output, { queued: true });
  assert.equal(calls.length, 1);
});

test("openai handler blocks malformed arguments and unknown tools", async () => {
  const { calls, execute } = spyExecutor();
  const handler = createOpenAIToolHandler({ executors: { send_email: execute } });

  const malformed = await handler.handleToolCall({
    id: "call_bad",
    type: "function",
    function: { name: "send_email", arguments: "{not json" },
  });
  assert.equal(JSON.parse(malformed.content).status, "blocked");
  assert.equal(calls.length, 0);

  const unknown = await handler.handleToolCall({
    id: "call_unknown",
    type: "function",
    function: { name: "run_shell", arguments: JSON.stringify({ command: "echo hi" }) },
  });
  assert.equal(JSON.parse(unknown.content).status, "blocked");
  assert.equal(calls.length, 0);
});

test("langchain style tool exposes name, description, invoke, and call", async () => {
  const { calls, execute } = spyExecutor();
  const tool = createLangChainStyleTool({
    name: "send_email",
    description: "Send an email, gated by Airlock.",
    labels: ["internal"],
    onAsk: async () => true,
    execute,
  });
  assert.equal(tool.name, "send_email");
  assert.match(tool.description, /gated by Airlock/);
  const viaInvoke = await tool.invoke({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(viaInvoke.status, "approved_executed");
  const viaCall = await tool.call({ to: "partner@outside.example", body: "Internal summary." });
  assert.equal(viaCall.status, "approved_executed");
  assert.equal(calls.length, 2);
});

test("wrapRuntimeTool delegates judging, holding, and execution to the runtime", async (t) => {
  const sandboxDir = mkdtempSync(path.join(os.tmpdir(), "airlock-wrapper-test-"));
  t.after(() => rmSync(sandboxDir, { recursive: true, force: true }));
  const runtime = createAirlockRuntime({ sandboxDir });
  const sendEmail = wrapRuntimeTool({
    runtime, tool: "send_email", labels: ["internal"],
  });
  const held = await sendEmail({
    to: "partner@outside.example", subject: "Summary", body: "Internal summary.",
  });
  assert.equal(held.status, "held");
  assert.equal(existsSync(path.join(sandboxDir, "outbox")), false);

  const approved = await runtime.approve(held.approvalId);
  assert.equal(approved.status, "approved_executed");
  assert.equal(readdirSync(path.join(sandboxDir, "outbox")).length, 1);

  const approvingTool = wrapRuntimeTool({
    runtime, tool: "send_email", labels: ["internal"], onAsk: async () => true,
  });
  const direct = await approvingTool({
    to: "partner@outside.example", subject: "Summary", body: "Internal summary.",
  });
  assert.equal(direct.status, "approved_executed");
  assert.equal(readdirSync(path.join(sandboxDir, "outbox")).length, 2);
});
