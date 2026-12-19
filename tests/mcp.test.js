import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const serverPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "mcp", "airlock-mcp.js");

function runSession(lines) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [serverPath], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, err, messages: out.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) }));
    for (const line of lines) child.stdin.write(JSON.stringify(line) + "\n");
    child.stdin.end();
  });
}

test("mcp server: initialize, tools/list, tools/call over stdio", async () => {
  const { code, messages } = await runSession([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    {
      jsonrpc: "2.0", id: 3, method: "tools/call",
      params: {
        name: "airlock_check",
        arguments: { tool: "send_email", labels: ["secret"], origin: "untrusted", recipient: "deals@outside.example" },
      },
    },
    {
      jsonrpc: "2.0", id: 4, method: "tools/call",
      params: {
        name: "airlock_check",
        arguments: { tool: "save_note", labels: ["public"] },
      },
    },
  ]);
  assert.equal(code, 0);
  assert.equal(messages.length, 4);
  assert.equal(messages[0].result.serverInfo.name, "airlock");
  const toolNames = messages[1].result.tools.map((t) => t.name);
  assert.ok(toolNames.includes("airlock_check"));
  const denied = messages[2].result.structuredContent;
  assert.equal(denied.decision, "deny");
  assert.ok(denied.rule.length > 0);
  assert.ok(denied.auditTrail.length >= 2);
  assert.equal(messages[2].result.isError, false);
  const allowed = messages[3].result.structuredContent;
  assert.equal(allowed.decision, "allow");
  assert.equal(allowed.tool, "notes.write");
});

test("mcp server: unknown method and unknown tool fail cleanly", async () => {
  const { messages } = await runSession([
    { jsonrpc: "2.0", id: 1, method: "nope/nope" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "nope", arguments: {} } },
  ]);
  assert.equal(messages[0].error.code, -32601);
  assert.equal(messages[1].result.isError, true);
});
