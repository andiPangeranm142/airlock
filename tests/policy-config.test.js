import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluate, DEFAULT_POLICY } from "../src/policy.js";
import {
  PolicyConfigError, loadPolicyFile, parsePolicyJson, validatePolicyConfig,
} from "../runtime/policy-config.js";
import { createAirlockRuntime } from "../runtime/airlock-runtime.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

function tempDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-policy-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writePolicy(dir, contents, name = "policy.json") {
  const file = path.join(dir, name);
  writeFileSync(file, typeof contents === "string" ? contents : JSON.stringify(contents), "utf8");
  return file;
}

test("a partial policy merges over the defaults", () => {
  const policy = validatePolicyConfig({ riskAskThreshold: 70 });
  assert.equal(policy.riskAskThreshold, 70);
  assert.deepEqual(policy.grantedScopes, DEFAULT_POLICY.grantedScopes);
  assert.deepEqual(policy.allowlistedDomains, DEFAULT_POLICY.allowlistedDomains);
  assert.equal(policy.blockSecretToSinks, true);
});

test("an empty policy object is the default policy", () => {
  assert.deepEqual(validatePolicyConfig({}), DEFAULT_POLICY);
});

test("unknown fields fail closed and name the field", () => {
  assert.throws(
    () => validatePolicyConfig({ blockSecrets: true }),
    (err) => err instanceof PolicyConfigError &&
      /unknown field "blockSecrets"/.test(err.message) &&
      /Known fields:/.test(err.message));
  assert.throws(
    () => parsePolicyJson('{"riskAskThreshold": 70, "extra": 1}', "test"),
    /unknown field "extra"/);
});

test("wrong types fail closed with the expected shape", () => {
  const cases = [
    [{ blockSecretToSinks: "yes" }, /"blockSecretToSinks" must be true or false/],
    [{ grantedScopes: "email.send" }, /"grantedScopes" must be an array of strings/],
    [{ grantedScopes: [42] }, /"grantedScopes" must contain only non-empty strings/],
    [{ allowlistedDomains: "company.example" }, /"allowlistedDomains" must be an array/],
    [{ riskAskThreshold: "70" }, /"riskAskThreshold" must be a number/],
    [{ riskAskThreshold: 101 }, /"riskAskThreshold" must be from 0 to 100/],
    [{ riskAskThreshold: -1 }, /"riskAskThreshold" must be from 0 to 100/],
    [{ enforceCapabilities: null }, /"enforceCapabilities" must be true or false/],
  ];
  for (const [input, pattern] of cases) {
    assert.throws(() => validatePolicyConfig(input), pattern, JSON.stringify(input));
  }
});

test("unknown scopes and malformed domains fail closed", () => {
  assert.throws(
    () => validatePolicyConfig({ grantedScopes: ["email.send", "root.access"] }),
    /unknown scope "root\.access"/);
  for (const domain of ["https://company.example", "company.example/path", "*.example", "user@company.example", "company"]) {
    assert.throws(
      () => validatePolicyConfig({ allowlistedDomains: [domain] }),
      /not a plain domain name/,
      domain);
  }
  const policy = validatePolicyConfig({ allowlistedDomains: ["Partner.Example"] });
  assert.deepEqual(policy.allowlistedDomains, ["partner.example"]);
});

test("non-object documents and invalid JSON fail closed", () => {
  assert.throws(() => validatePolicyConfig([1, 2]), /top level must be a JSON object/);
  assert.throws(() => validatePolicyConfig("policy"), /top level must be a JSON object/);
  assert.throws(() => parsePolicyJson("{not json", "test"), /not valid JSON/);
  assert.throws(() => loadPolicyFile("/nonexistent/airlock-policy.json"), /Cannot read policy file/);
});

test("a valid custom policy really changes verdicts", () => {
  const call = {
    tool: "email.send", payloadLabels: ["pii"], origin: "agent",
    destination: "external", recipient: "ops@partner.example",
  };
  assert.equal(evaluate(call, DEFAULT_POLICY).decision, "deny");
  const custom = validatePolicyConfig({
    allowlistedDomains: ["company.example", "partner.example"],
  });
  const verdict = evaluate(call, custom);
  assert.equal(verdict.decision, "ask");
  assert.equal(verdict.rule, "PII_ALLOWLISTED_REVIEW");

  const noteCall = {
    tool: "notes.write", payloadLabels: ["secret"], origin: "agent", destination: "internal",
  };
  assert.equal(evaluate(noteCall, DEFAULT_POLICY).decision, "allow");
  const strict = validatePolicyConfig({ riskAskThreshold: 60 });
  assert.equal(evaluate(noteCall, strict).decision, "ask");
  assert.equal(evaluate(noteCall, strict).rule, "RISK_THRESHOLD");
});

test("runtime refuses an invalid policy instead of falling back", (t) => {
  const dir = tempDir(t);
  const bad = writePolicy(dir, { unknownSwitch: true });
  assert.throws(
    () => createAirlockRuntime({ sandboxDir: path.join(dir, "sandbox"), policyPath: bad }),
    PolicyConfigError);
  assert.equal(existsSync(path.join(dir, "sandbox")), false,
    "sandbox is not created when the policy is invalid");
  assert.throws(
    () => createAirlockRuntime({
      sandboxDir: path.join(dir, "sandbox2"),
      policy: { riskAskThreshold: "low" },
    }),
    /"riskAskThreshold" must be a number/);
});

test("cli checker judges with a custom policy and stops on an invalid one", (t) => {
  const dir = tempDir(t);
  const transcript = JSON.stringify([{
    tool: "send_email",
    args: { to: "ops@partner.example", body: "Customer contact list." },
    labels: ["pii"],
  }]);
  const cli = path.join(root, "cli", "airlock-check.js");
  const run = (args) => spawnSync(process.execPath, [cli, ...args],
    { input: transcript, encoding: "utf8", cwd: root });

  const byDefault = run([]);
  assert.equal(byDefault.status, 1);
  assert.match(byDefault.stdout, /DENY\s+email\.send/);

  const custom = writePolicy(dir, {
    allowlistedDomains: ["company.example", "partner.example"],
  });
  const withCustom = run(["--policy", custom]);
  assert.equal(withCustom.status, 0);
  assert.match(withCustom.stdout, /ASK\s+email\.send rule=PII_ALLOWLISTED_REVIEW/);

  const invalid = writePolicy(dir, { allowlistedDomain: ["partner.example"] }, "bad.json");
  const stopped = run(["--policy", invalid]);
  assert.equal(stopped.status, 2);
  assert.match(stopped.stderr, /unknown field "allowlistedDomain"/);
  assert.ok(!stopped.stdout.includes("email.send"), "nothing is judged under an invalid policy");

  const missing = run(["--policy", path.join(dir, "nope.json")]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /Cannot read policy file/);
});

function runMcp(lines, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(root, "mcp", "airlock-mcp.js")], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...env },
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", (code) => resolve({
      code, err,
      messages: out.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)),
    }));
    for (const line of lines) child.stdin.write(`${JSON.stringify(line)}\n`);
    child.stdin.end();
  });
}

test("mcp server judges with AIRLOCK_POLICY_FILE and stops on an invalid one", async (t) => {
  const dir = tempDir(t);
  const custom = writePolicy(dir, {
    allowlistedDomains: ["company.example", "partner.example"],
  });
  const lines = [
    {
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: {
        name: "airlock_check",
        arguments: { tool: "send_email", labels: ["pii"], recipient: "ops@partner.example" },
      },
    },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "airlock_policy", arguments: {} } },
  ];
  const byDefault = await runMcp(lines);
  assert.equal(byDefault.messages[0].result.structuredContent.decision, "deny");
  assert.equal(byDefault.messages[1].result.structuredContent.policySource, "default policy");

  const withCustom = await runMcp(lines, { AIRLOCK_POLICY_FILE: custom });
  assert.equal(withCustom.code, 0);
  assert.equal(withCustom.messages[0].result.structuredContent.decision, "ask");
  assert.equal(withCustom.messages[0].result.structuredContent.rule, "PII_ALLOWLISTED_REVIEW");
  assert.equal(withCustom.messages[1].result.structuredContent.policySource, custom);

  const invalid = writePolicy(dir, "{broken", "broken.json");
  const stopped = await runMcp(lines, { AIRLOCK_POLICY_FILE: invalid });
  assert.equal(stopped.code, 2);
  assert.match(stopped.err, /not valid JSON/);
  assert.equal(stopped.messages.length, 0, "server serves nothing under an invalid policy");
});

test("runtime cli holds, lists, approves once, and denies across processes", (t) => {
  const dir = tempDir(t);
  const sandbox = path.join(dir, "sandbox");
  const cli = path.join(root, "cli", "airlock-run.js");
  const run = (args) => spawnSync(process.execPath, [cli, ...args],
    { encoding: "utf8", cwd: root });
  const call = JSON.stringify({
    tool: "send_email",
    args: { to: "partner@outside.example", subject: "Summary", body: "Internal summary." },
    labels: ["internal"],
  });

  const held = run(["run", "--sandbox", sandbox, "--call", call]);
  assert.equal(held.status, 3, held.stderr);
  assert.match(held.stdout, /HELD email\.send/);
  assert.match(held.stdout, /Held as approval 1/);
  assert.equal(existsSync(path.join(sandbox, "outbox")), false);

  const listed = run(["list", "--sandbox", sandbox]);
  assert.equal(listed.status, 0);
  assert.match(listed.stdout, /#1 pending email\.send rule=INTERNAL_TO_EXTERNAL/);

  const approved = run(["approve", "--sandbox", sandbox, "1"]);
  assert.equal(approved.status, 0, approved.stderr);
  assert.match(approved.stdout, /APPROVED_EXECUTED email\.send/);
  assert.equal(readdirSync(path.join(sandbox, "outbox")).length, 1);

  const again = run(["approve", "--sandbox", sandbox, "1"]);
  assert.equal(again.status, 2);
  assert.match(again.stderr, /exactly once/);
  assert.equal(readdirSync(path.join(sandbox, "outbox")).length, 1);

  const heldAgain = run(["run", "--sandbox", sandbox, "--call", call]);
  assert.equal(heldAgain.status, 3);
  const denied = run(["deny", "--sandbox", sandbox, "2"]);
  assert.equal(denied.status, 0);
  assert.match(denied.stdout, /DENIED_BY_HUMAN email\.send/);
  assert.equal(readdirSync(path.join(sandbox, "outbox")).length, 1);

  const audit = run(["audit", "--sandbox", sandbox]);
  assert.equal(audit.status, 0);
  assert.match(audit.stdout, /# Airlock runtime audit log/);
  assert.match(audit.stdout, /held_for_approval/);
});

test("runtime cli stops on an invalid policy and executes nothing", (t) => {
  const dir = tempDir(t);
  const sandbox = path.join(dir, "sandbox");
  const invalid = writePolicy(dir, { grantedScopes: ["email.send", "everything"] });
  const cli = path.join(root, "cli", "airlock-run.js");
  const result = spawnSync(process.execPath, [
    cli, "run", "--sandbox", sandbox, "--policy", invalid,
    "--call", JSON.stringify({
      tool: "save_note", args: { title: "Brief", body: "Hello." }, labels: ["public"],
    }),
  ], { encoding: "utf8", cwd: root });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /unknown scope "everything"/);
  assert.equal(existsSync(sandbox), false);
});
