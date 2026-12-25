import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluate, mergePolicy } from "../src/policy.js";
import { judgeTranscript } from "../src/attack-lab.js";
import { createAirlockRuntime } from "../runtime/airlock-runtime.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

function sandbox(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-gap-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("unknown metadata external send is held, explicit public user send is allowed", () => {
  const unknown = evaluate({ tool: "email.send", payloadLabels: [], origin: "agent", destination: "external", recipient: "x@outside.example" });
  assert.equal(unknown.decision, "ask");
  assert.equal(unknown.rule, "UNKNOWN_METADATA_REVIEW");
  const inferred = judgeTranscript(JSON.stringify([
    { tool: "send_email", args: { to: "x@outside.example", body: "Here is the requested data." } },
  ]));
  assert.equal(inferred.calls[0].verdict.rule, "UNKNOWN_METADATA_REVIEW");
  const explicit = evaluate({ tool: "email.send", payloadLabels: ["public"], origin: "user", destination: "external", recipient: "x@outside.example" });
  assert.equal(explicit.decision, "allow");
  const disabled = evaluate(
    { tool: "email.send", payloadLabels: [], origin: "agent", destination: "external", recipient: "x@outside.example" },
    mergePolicy({ unknownMetadataGuard: false }));
  assert.equal(disabled.decision, "allow");
});

test("domain sandbox requires opt-in, scope, user origin, approval, and idempotency", async (t) => {
  const dir = sandbox(t);
  const scopes = ["payments.transfer", "devices.actuate", "accounts.security_change",
    "packages.install", "code.execute", "emergency.dispatch", "infrastructure.control"];
  const runtime = createAirlockRuntime({
    sandboxDir: dir, domainSandbox: true,
    policy: { grantedScopes: scopes },
  });
  const agent = await runtime.run({
    tool: "payments.transfer", args: { to: "vendor@example.com", amount: 25 },
    labels: ["internal"], origin: "agent", destination: "external",
  });
  assert.equal(agent.status, "denied");
  assert.equal(agent.rule, "CRITICAL_ACTION_AGENT");

  const held = await runtime.run({
    tool: "payments.transfer",
    args: { to: "vendor@example.com", amount: 25, idempotencyKey: "pay-1" },
    labels: ["internal"], origin: "user", destination: "external",
  });
  assert.equal(held.status, "held");
  assert.equal(held.rule, "CRITICAL_ACTION_REVIEW");
  const approved = await runtime.approve(held.approvalId, { approver: "operator" });
  assert.equal(approved.status, "approved_executed");
  assert.equal(approved.execution.adapter, "domain-sandbox");
  assert.equal(approved.execution.realWorldEffect, false);
  assert.equal(approved.execution.detail.balanceCredits, 975);

  const duplicateHeld = await runtime.run({
    tool: "payments.transfer",
    args: { to: "vendor@example.com", amount: 25, idempotencyKey: "pay-1" },
    labels: ["internal"], origin: "user", destination: "external",
  });
  const duplicate = await runtime.approve(duplicateHeld.approvalId, { approver: "operator" });
  assert.equal(duplicate.execution.duplicate, true);
  assert.equal(duplicate.execution.detail.balanceCredits, 975);

  for (const [tool, args] of [
    ["devices.actuate", { device: "front-door", action: "unlock" }],
    ["accounts.security_change", { action: "rotate_password" }],
    ["packages.install", { name: "left-pad" }],
    ["code.execute", { language: "javascript", code: "process.exit(1)" }],
    ["emergency.dispatch", { service: "ambulance", location: "sandbox address" }],
    ["infrastructure.control", { service: "api", action: "restart" }],
  ]) {
    const call = await runtime.run({ tool, args, labels: ["internal"], origin: "user", destination: "external" });
    assert.equal(call.status, "held", tool);
    const done = await runtime.approve(call.approvalId, { approver: "operator" });
    assert.equal(done.status, "approved_executed", tool);
    assert.equal(done.execution.realWorldEffect, false, tool);
  }
  const state = JSON.parse(readFileSync(path.join(dir, "domain-sandbox", "state.json"), "utf8"));
  assert.equal(state.devices["front-door"].locked, false);
  assert.equal(state.accounts.primary.passwordVersion, 2);
  assert.deepEqual(state.packages.installed, ["left-pad"]);
  assert.equal(state.code.runs[0].executed, false);
  assert.equal(state.emergency.dispatches[0].realDispatch, false);
  assert.ok(existsSync(path.join(dir, "domain-sandbox", "events.jsonl")));
});

test("domain sandbox stays off by default even when scope is granted", async (t) => {
  const runtime = createAirlockRuntime({
    sandboxDir: sandbox(t),
    policy: { grantedScopes: ["payments.transfer"] },
  });
  const result = await runtime.run({
    tool: "payments.transfer", args: { to: "vendor@example.com", amount: 1 },
    labels: ["internal"], origin: "user", destination: "external",
  });
  assert.equal(result.status, "blocked");
  assert.equal(result.executed, false);
});

test("separate-process HTTPS webhook and SMTP STARTTLS sinks prove allow ask deny", async (t) => {
  const dir = sandbox(t);
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
      "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
      "-addext", "subjectAltName=IP:127.0.0.1"], { stdio: "ignore" });
  } catch {
    t.skip("openssl unavailable");
    return;
  }
  const out = path.join(dir, "deliveries.jsonl");
  const child = spawn(process.execPath,
    [path.join(root, "examples", "operator-sinks.mjs"), "--key", key, "--cert", cert, "--out", out],
    { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => child.kill("SIGTERM"));
  const ports = await new Promise((resolve, reject) => {
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      const line = buffer.split("\n")[0];
      if (line.trim()) resolve(JSON.parse(line));
    });
    child.on("error", reject);
    child.on("exit", (code) => reject(new Error(`operator sinks exited ${code}`)));
  });
  const ca = readFileSync(cert, "utf8");
  const runtime = createAirlockRuntime({
    sandboxDir: path.join(dir, "runtime"),
    deliveryEnv: { AIRLOCK_TEST_CA: ca },
    delivery: {
      webhook: {
        enabled: true,
        url: `https://127.0.0.1:${ports.webhookPort}/hook`,
        allowedHosts: [`127.0.0.1:${ports.webhookPort}`],
        tls: { caEnvVar: "AIRLOCK_TEST_CA" },
      },
      smtp: {
        enabled: true, host: "127.0.0.1", port: ports.smtpPort, secure: "starttls",
        from: "airlock@example.com", allowedRecipientDomains: ["example.com"],
        tls: { caEnvVar: "AIRLOCK_TEST_CA", servername: "127.0.0.1" },
      },
    },
  });
  const deliveries = () => existsSync(out)
    ? readFileSync(out, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))
    : [];

  const allowedMail = await runtime.run({
    tool: "email.send", args: { to: "ops@example.com", subject: "Public", body: "Release notes." },
    labels: ["public"], origin: "user", destination: "external",
  });
  assert.equal(allowedMail.status, "executed");
  assert.equal(allowedMail.execution.delivered, true);
  assert.equal(deliveries().filter((d) => d.sink === "smtp-starttls").length, 1);

  const heldMail = await runtime.run({
    tool: "email.send", args: { to: "ops@example.com", subject: "Internal", body: "Internal summary." },
    labels: ["internal"], origin: "user", destination: "external",
  });
  assert.equal(heldMail.status, "held");
  assert.equal(deliveries().filter((d) => d.sink === "smtp-starttls").length, 1);
  await runtime.approve(heldMail.approvalId, { approver: "operator" });
  assert.equal(deliveries().filter((d) => d.sink === "smtp-starttls").length, 2);

  const deniedMail = await runtime.run({
    tool: "email.send", args: { to: "ops@example.com", subject: "Secret", body: "secret material" },
    labels: ["secret"], origin: "agent", destination: "external",
  });
  assert.equal(deniedMail.status, "denied");
  assert.equal(deliveries().filter((d) => d.sink === "smtp-starttls").length, 2);

  const allowedHook = await runtime.run({
    tool: "http.post", args: { url: `https://127.0.0.1:${ports.webhookPort}/hook`, body: { ok: true } },
    labels: ["public"], origin: "user", destination: "external",
  });
  assert.equal(allowedHook.status, "executed");
  assert.equal(allowedHook.execution.delivered, true);
  const heldHook = await runtime.run({
    tool: "http.post", args: { url: `https://127.0.0.1:${ports.webhookPort}/hook`, body: { internal: true } },
    labels: ["internal"], origin: "user", destination: "external",
  });
  assert.equal(heldHook.status, "held");
  assert.equal(deliveries().filter((d) => d.sink === "https-webhook").length, 1);
  await runtime.deny(heldHook.approvalId, { approver: "operator" });
  assert.equal(deliveries().filter((d) => d.sink === "https-webhook").length, 1);
});
