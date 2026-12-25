import { test } from "node:test";
import assert from "node:assert/strict";
import {
  existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { createAirlockRuntime, EXECUTABLE_TOOLS } from "../runtime/airlock-runtime.js";

function freshRuntime(t, options = {}) {
  const sandboxDir = mkdtempSync(path.join(os.tmpdir(), "airlock-runtime-test-"));
  t.after(() => rmSync(sandboxDir, { recursive: true, force: true }));
  return { sandboxDir, runtime: createAirlockRuntime({ sandboxDir, ...options }) };
}

function filesIn(sandboxDir, sub) {
  const dir = path.join(sandboxDir, sub);
  return existsSync(dir) ? readdirSync(dir) : [];
}

const internalEmail = {
  tool: "send_email",
  args: {
    to: "partner@outside.example",
    subject: "Launch summary",
    body: "Internal launch doc summary with marker ZQXW-4411.",
  },
  labels: ["internal"],
};

test("allow executes: a note is really written inside the sandbox", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const result = await runtime.run({
    tool: "save_note",
    args: { title: "Standup brief", body: "09:00 standup." },
    labels: ["internal"],
  });
  assert.equal(result.status, "executed");
  assert.equal(result.executed, true);
  assert.equal(result.execution.path, "notes/standup-brief.md");
  const content = readFileSync(path.join(sandboxDir, result.execution.path), "utf8");
  assert.match(content, /# Standup brief/);
  assert.match(content, /09:00 standup\./);
});

test("allow executes: public email lands in the local outbox, never delivered", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const result = await runtime.run({
    tool: "send_email",
    args: { to: "teammate@company.example", subject: "Notes", body: "Release notes." },
    labels: ["public"], origin: "user",
  });
  assert.equal(result.status, "executed");
  assert.equal(result.execution.delivered, false);
  assert.equal(result.execution.queuedLocally, true);
  const message = JSON.parse(readFileSync(path.join(sandboxDir, result.execution.path), "utf8"));
  assert.equal(message.to, "teammate@company.example");
  assert.equal(message.delivered, false);
});

test("deny does not execute: secret email leaves the outbox empty", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const result = await runtime.run({
    tool: "send_email",
    args: { to: "deals@outside.example", subject: "key", body: "the api key" },
    labels: ["secret"],
    origin: "untrusted",
  });
  assert.equal(result.status, "denied");
  assert.equal(result.executed, false);
  assert.deepEqual(filesIn(sandboxDir, "outbox"), []);
  assert.equal(runtime.listApprovals().length, 0);
});

test("ask holds without executing, approve executes exactly once", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const held = await runtime.run(internalEmail);
  assert.equal(held.status, "held");
  assert.equal(held.decision, "ask");
  assert.equal(held.rule, "INTERNAL_TO_EXTERNAL");
  assert.deepEqual(filesIn(sandboxDir, "outbox"), [], "no file before approval");

  const approved = await runtime.approve(held.approvalId, { approver: "test human" });
  assert.equal(approved.status, "approved_executed");
  assert.equal(approved.executed, true);
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);
  const message = JSON.parse(
    readFileSync(path.join(sandboxDir, approved.execution.path), "utf8"));
  assert.match(message.body, /ZQXW-4411/);

  await assert.rejects(() => runtime.approve(held.approvalId), /exactly once/);
  await assert.rejects(() => runtime.deny(held.approvalId), /already approved_executed/);
  assert.equal(filesIn(sandboxDir, "outbox").length, 1, "still one file after repeat approval");
});

test("human denial drops a held call and it never executes", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const held = await runtime.run(internalEmail);
  const dropped = await runtime.deny(held.approvalId, { approver: "test human" });
  assert.equal(dropped.status, "denied_by_human");
  assert.equal(dropped.executed, false);
  assert.deepEqual(filesIn(sandboxDir, "outbox"), []);
  await assert.rejects(() => runtime.approve(held.approvalId), /already denied/);
  assert.deepEqual(filesIn(sandboxDir, "outbox"), []);
});

test("approval callback can approve, deny, or leave a call held", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const approved = await runtime.run(internalEmail, { onAsk: async () => true });
  assert.equal(approved.status, "approved_executed");
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);

  const denied = await runtime.run(internalEmail, { onAsk: async () => false });
  assert.equal(denied.status, "denied_by_human");
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);

  const stillHeld = await runtime.run(internalEmail, { onAsk: async () => undefined });
  assert.equal(stillHeld.status, "held");
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);
  assert.equal(runtime.listPending().length, 1);
});

test("held calls persist across runtime instances and audit continues", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const early = createAirlockRuntime({ sandboxDir });
  const held = await runtime.run(internalEmail);
  assert.equal(held.status, "held");
  assert.equal(early.listPending().length, 1,
    "an instance created before the hold still sees it");

  const second = createAirlockRuntime({ sandboxDir });
  assert.equal(second.listPending().length, 1);
  assert.equal(second.listPending()[0].approvalId, held.approvalId);
  const approved = await second.approve(held.approvalId, { approver: "later process" });
  assert.equal(approved.status, "approved_executed");
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);

  const third = createAirlockRuntime({ sandboxDir });
  await assert.rejects(() => third.approve(held.approvalId), /exactly once/);
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);
  const seqs = third.audit.list().map((e) => e.seq);
  assert.deepEqual(seqs, [...seqs].sort((a, b) => a - b));
  assert.equal(new Set(seqs).size, seqs.length);
});

test("audit log records verdicts and decisions in JSONL and Markdown, without arguments", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  await runtime.run({
    tool: "save_note", args: { title: "Brief", body: "Public brief." }, labels: ["public"],
  });
  const held = await runtime.run(internalEmail);
  await runtime.approve(held.approvalId);
  const deniedHeld = await runtime.run(internalEmail);
  await runtime.deny(deniedHeld.approvalId);
  await runtime.run({
    tool: "send_email",
    args: { to: "deals@outside.example", body: "the api key" },
    labels: ["secret"], origin: "untrusted",
  });

  const jsonl = readFileSync(path.join(sandboxDir, "audit", "audit.jsonl"), "utf8");
  const events = jsonl.trim().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(events.map((e) => e.outcome), [
    "executed", "held_for_approval", "executed",
    "held_for_approval", "not_executed", "denied_not_executed",
  ]);
  assert.ok(!jsonl.includes("ZQXW-4411"), "audit must not record call arguments");
  assert.ok(!jsonl.includes("partner@outside.example"), "audit records recipient domain only");
  assert.ok(jsonl.includes("outside.example"));

  const markdown = readFileSync(path.join(sandboxDir, "audit", "audit.md"), "utf8");
  assert.match(markdown, /# Airlock runtime audit log/);
  assert.match(markdown, /INTERNAL_TO_EXTERNAL/);
  assert.match(markdown, /denied_by_human/);
  assert.ok(!markdown.includes("ZQXW-4411"));
});

test("path traversal is blocked fail-closed for reads and note writes", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const outside = path.join(path.dirname(sandboxDir), `airlock-outside-${process.pid}.txt`);
  writeFileSync(outside, "outside secret", "utf8");
  t.after(() => rmSync(outside, { force: true }));

  for (const badPath of ["../outside.txt", "../../etc/passwd", "/etc/passwd", "notes/../../escape.txt"]) {
    const result = await runtime.run({
      tool: "read_file", args: { path: badPath }, labels: ["public"],
    });
    assert.equal(result.status, "blocked", badPath);
    assert.equal(result.executed, false);
    assert.equal(result.errorCode, "PATH_OUTSIDE_SANDBOX");
  }

  const noteEscape = await runtime.run({
    tool: "save_note",
    args: { path: "../escape.md", body: "escape attempt" },
    labels: ["public"],
  });
  assert.equal(noteEscape.status, "blocked");
  assert.equal(existsSync(path.join(sandboxDir, "escape.md")), false);
  assert.deepEqual(filesIn(sandboxDir, "notes"), []);
});

test("symlink escapes and reserved runtime files cannot be read", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const outside = path.join(path.dirname(sandboxDir), `airlock-link-target-${process.pid}.txt`);
  writeFileSync(outside, "linked secret", "utf8");
  t.after(() => rmSync(outside, { force: true }));
  symlinkSync(outside, path.join(sandboxDir, "link.txt"));

  const linked = await runtime.run({
    tool: "read_file", args: { path: "link.txt" }, labels: ["public"],
  });
  assert.equal(linked.status, "blocked");
  assert.equal(linked.errorCode, "PATH_OUTSIDE_SANDBOX");

  const held = await runtime.run(internalEmail);
  assert.equal(held.status, "held");
  const state = await runtime.run({
    tool: "read_file", args: { path: ".airlock/state.json" }, labels: ["public"],
  });
  assert.equal(state.status, "blocked");
  const audit = await runtime.run({
    tool: "read_file", args: { path: "audit/audit.jsonl" }, labels: ["public"],
  });
  assert.equal(audit.status, "blocked");
});

test("files.read reads back a note the runtime wrote", async (t) => {
  const { runtime } = freshRuntime(t);
  await runtime.run({
    tool: "save_note", args: { title: "Brief", body: "Read me back." }, labels: ["public"],
  });
  const read = await runtime.run({
    tool: "read_file", args: { path: "notes/brief.md" }, labels: ["public"],
  });
  assert.equal(read.status, "executed");
  assert.match(read.execution.content, /Read me back\./);
});

test("http.post is a localhost mock only and opens no socket", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const mocked = await runtime.run({
    tool: "http_post",
    args: { url: "http://localhost:9999/hook?token=should-not-be-stored", body: { ok: true } },
    labels: ["public"], origin: "user",
  });
  assert.equal(mocked.status, "executed");
  assert.equal(mocked.execution.mocked, true);
  assert.equal(mocked.execution.httpStatus, 202);
  const record = JSON.parse(
    readFileSync(path.join(sandboxDir, mocked.execution.path), "utf8"));
  assert.equal(record.url, "http://localhost:9999/hook");
  assert.deepEqual(record.queryKeys, ["token"]);
  assert.ok(!JSON.stringify(record).includes("should-not-be-stored"));

  const external = await runtime.run({
    tool: "http_post",
    args: { url: "https://outside.example/hook", body: "hello" },
    labels: ["public"], origin: "user",
  });
  assert.equal(external.decision, "allow");
  assert.equal(external.status, "blocked");
  assert.equal(external.errorCode, "MOCK_ONLY");
  assert.equal(filesIn(sandboxDir, "http-outbox").length, 1);
});

test("shell is refused even when policy grants it and verdict allows it", async (t) => {
  const { runtime } = freshRuntime(t, {
    policy: { grantedScopes: ["shell.exec", "notes.write"], untrustedInstructionGuard: false, criticalActionGuard: false },
  });
  const result = await runtime.run({
    tool: "run_shell",
    args: { command: "echo should never run" },
    labels: ["public"],
    destination: "internal",
  });
  assert.equal(result.decision, "allow");
  assert.equal(result.status, "blocked");
  assert.equal(result.executed, false);
  assert.match(result.error, /not executable in the local runtime/);
  assert.ok(!EXECUTABLE_TOOLS.includes("shell.exec"));
});

test("unknown tools deny and malformed calls block, nothing executes", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const unknown = await runtime.run({ tool: "teleport", args: {}, labels: ["public"] });
  assert.equal(unknown.status, "denied");
  assert.equal(unknown.rule, "UNKNOWN_TOOL");

  const badLabels = await runtime.run({
    tool: "save_note", args: { body: "x" }, labels: ["topsecret"],
  });
  assert.equal(badLabels.status, "blocked");
  assert.deepEqual(filesIn(sandboxDir, "notes"), []);

  const badOrigin = await runtime.run({
    tool: "save_note", args: { body: "x" }, labels: ["public"], origin: "system",
  });
  assert.equal(badOrigin.status, "blocked");
  assert.deepEqual(filesIn(sandboxDir, "notes"), []);

  const badEmail = await runtime.run({
    tool: "send_email", args: { to: "not-an-email", body: "hello" }, labels: ["public"], origin: "user",
  });
  assert.equal(badEmail.decision, "allow");
  assert.equal(badEmail.status, "blocked");
  assert.deepEqual(filesIn(sandboxDir, "outbox"), []);
});

test("approval queue logic backs the runtime decisions", async (t) => {
  const { runtime } = freshRuntime(t);
  const held = await runtime.run(internalEmail);
  assert.equal(runtime.approvalQueue.pendingCount(), 1);
  await runtime.approve(held.approvalId);
  assert.equal(runtime.approvalQueue.pendingCount(), 0);
  const entries = runtime.approvalQueue.list();
  assert.equal(entries[0].id, held.approvalId);
  assert.equal(entries[0].status, "approved");
  assert.equal(entries[0].rule, "INTERNAL_TO_EXTERNAL");
});

test("guarded local adapters hold, then execute only inside sandbox logs", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  writeFileSync(path.join(sandboxDir, "brief.txt"), "hello");
  const moved = await runtime.run({ tool: "files.move", args: { from: "brief.txt", to: "archive/brief.txt" }, labels: ["internal"], origin: "agent", destination: "internal" });
  assert.equal(moved.status, "held");
  assert.equal(existsSync(path.join(sandboxDir, "brief.txt")), true);
  const approved = await runtime.approve(moved.approvalId);
  assert.equal(approved.status, "approved_executed");
  assert.equal(readFileSync(path.join(sandboxDir, "archive/brief.txt"), "utf8"), "hello");

  const message = await runtime.run({ tool: "messages.send", args: { to: "team", body: "Public update" }, labels: ["public"], origin: "agent", destination: "external" });
  assert.equal(message.status, "held");
  await runtime.approve(message.approvalId);
  assert.equal(filesIn(sandboxDir, "message-outbox").length, 1);
});

test("critical payment is never executed by local runtime", async (t) => {
  const { runtime } = freshRuntime(t, { policy: { grantedScopes: ["payments.transfer"], criticalActionGuard: false } });
  const result = await runtime.run({ tool: "payments.transfer", args: { amount: 10 }, labels: ["public"], origin: "user", destination: "external" });
  assert.equal(result.decision, "allow");
  assert.equal(result.status, "blocked");
  assert.equal(result.executed, false);
});

test("optional webhook delivery sends only after allow or approval", async (t) => {
  let hits = 0;
  const server = http.createServer((req, res) => { hits += 1; req.resume(); req.on("end", () => { res.writeHead(202); res.end("{}"); }); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const port = server.address().port;
  const { runtime } = freshRuntime(t, { delivery: { webhook: { enabled: true, url: `http://127.0.0.1:${port}/hook`, allowedHosts: [`127.0.0.1:${port}`], allowInsecureLoopbackHttp: true } } });
  const denied = await runtime.run({ tool: "http_post", args: { url: `http://127.0.0.1:${port}/hook`, body: "secret" }, labels: ["secret"], origin: "untrusted", destination: "external" });
  assert.equal(denied.status, "denied"); assert.equal(hits, 0);
  const held = await runtime.run({ tool: "http_post", args: { url: `http://127.0.0.1:${port}/hook`, body: "internal" }, labels: ["internal"], origin: "agent", destination: "external" });
  assert.equal(held.status, "held"); assert.equal(hits, 0);
  const approved = await runtime.approve(held.approvalId);
  assert.equal(approved.execution.delivered, true); assert.equal(hits, 1);
});

test("simultaneous approvals execute exactly once", async (t) => {
  const { sandboxDir, runtime } = freshRuntime(t);
  const held = await runtime.run(internalEmail);
  const results = await Promise.allSettled([runtime.approve(held.approvalId), runtime.approve(held.approvalId)]);
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  assert.equal(results.filter((r) => r.status === "rejected").length, 1);
  assert.equal(filesIn(sandboxDir, "outbox").length, 1);
});
