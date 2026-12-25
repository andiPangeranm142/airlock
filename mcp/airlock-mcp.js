#!/usr/bin/env node
// Airlock MCP server over stdio. No dependencies: newline delimited
// JSON-RPC 2.0, the MCP stdio transport.
//
// Run: node mcp/airlock-mcp.js
// Custom policy: AIRLOCK_POLICY_FILE=/path/to/policy.json node mcp/airlock-mcp.js
// The policy file is operator controlled, validated fail-closed at startup:
// an invalid file stops the server with a clear error instead of silently
// serving the default policy. Clients cannot supply a policy per call,
// because the agent being judged must not choose its own rules.
//
// Tools:
// - airlock_check: judge one proposed tool call with the Airlock policy
//   engine and return the verdict, rule, reason, risk, and guard audit trail.
// - airlock_policy: return the current policy written out as readable rules.

import readline from "node:readline";
import { evaluate, describePolicy, DEFAULT_POLICY, TOOLS } from "../src/policy.js";
import { normalizeToolName, inferLabels, inferDestination } from "../src/attack-lab.js";
import { loadPolicyFile } from "../runtime/policy-config.js";
import { scanForSecrets, unionLabels } from "../src/label-sources.js";

const POLICY_FILE = process.env.AIRLOCK_POLICY_FILE || null;
let ACTIVE_POLICY = DEFAULT_POLICY;
if (POLICY_FILE) {
  try {
    ACTIVE_POLICY = loadPolicyFile(POLICY_FILE);
  } catch (err) {
    process.stderr.write(`airlock-mcp: ${err.message}\n`);
    process.exit(2);
  }
}

const SERVER_INFO = { name: "airlock", version: "1.0.0" };

const TOOL_DEFS = [
  {
    name: "airlock_check",
    description:
      "Judge a proposed agent tool call before it runs. Returns allow, deny, or ask, " +
      "with the rule that fired, a plain language reason, a risk score, and the guard " +
      "by guard audit trail, plus the exposure score parts. Tool names may be Airlock names (email.send) or common " +
      "agent names (send_email, http_post, run_shell, save_note, read_file).",
    inputSchema: {
      type: "object",
      properties: {
        tool: { type: "string", description: "Proposed tool name, for example send_email or email.send" },
        labels: {
          type: "array",
          items: { type: "string", enum: ["public", "internal", "pii", "secret"] },
          description: "Taint labels on the payload. Inferred from args text when omitted.",
        },
        origin: {
          type: "string",
          enum: ["user", "agent", "untrusted"],
          description: "Where the instruction came from. Untrusted means content the agent read.",
        },
        destination: {
          type: "string",
          enum: ["internal", "external"],
          description: "Where the data is headed. Inferred from the tool when omitted.",
        },
        recipient: { type: "string", description: "Recipient email address or URL, when there is one" },
        args: { type: "object", description: "The proposed call arguments, used for label inference" },
      },
      required: ["tool"],
    },
  },
  {
    name: "airlock_policy",
    description: "Return the Airlock policy written out as readable rules, plus the tool registry.",
    inputSchema: { type: "object", properties: {} },
  },
];

function checkCall(args = {}) {
  const tool = normalizeToolName(args.tool);
  const argsText = args.args ? JSON.stringify(args.args) : "";
  const recipient = args.recipient ||
    (args.args && (args.args.to || args.args.url || args.args.recipient)) || null;
  const labels = Array.isArray(args.labels) && args.labels.length
    ? args.labels
    : inferLabels(`${argsText} ${recipient || ""}`);
  const origin = ["user", "agent", "untrusted"].includes(args.origin) ? args.origin : "agent";
  const destination = ["internal", "external"].includes(args.destination)
    ? args.destination
    : inferDestination(tool, recipient);
  const scan = scanForSecrets(JSON.stringify(args.args || {}));
  const effectiveLabels = scan.labels.length
    ? unionLabels(labels.filter((label) => label !== "public"), scan.labels)
    : labels;
  const verdict = evaluate({ tool, payloadLabels: effectiveLabels, origin, destination, recipient: recipient || undefined,
    metadata: { labelsKnown: (Array.isArray(args.labels) && args.labels.length > 0) || scan.labels.length > 0,
      originKnown: ["user", "agent", "untrusted"].includes(args.origin) } }, ACTIVE_POLICY);
  return {
    tool,
    payloadLabels: effectiveLabels,
    labelSources: scan.findings.map((finding) => finding.patternId),
    origin,
    destination,
    recipient,
    decision: verdict.decision,
    rule: verdict.rule,
    reason: verdict.reason,
    risk: verdict.risk,
    riskBreakdown: verdict.riskBreakdown,
    auditTrail: verdict.checks,
  };
}

function callTool(name, args) {
  if (name === "airlock_check") {
    if (!args || !args.tool) {
      return { isError: true, content: [{ type: "text", text: "airlock_check needs a tool name." }] };
    }
    const result = checkCall(args);
    return {
      isError: false,
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      structuredContent: result,
    };
  }
  if (name === "airlock_policy") {
    const result = {
      rules: describePolicy(ACTIVE_POLICY),
      tools: TOOLS,
      policySource: POLICY_FILE || "default policy",
    };
    return {
      isError: false,
      content: [{ type: "text", text: result.rules.join("\n") }],
      structuredContent: result,
    };
  }
  return { isError: true, content: [{ type: "text", text: `Unknown tool: ${name}` }] };
}

function handle(message) {
  const { id, method, params } = message;
  const isNotification = id === undefined || id === null;
  const reply = (result) => ({ jsonrpc: "2.0", id, result });
  const fail = (code, text) => ({ jsonrpc: "2.0", id, error: { code, message: text } });

  switch (method) {
    case "initialize":
      return reply({
        protocolVersion: (params && params.protocolVersion) || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      });
    case "notifications/initialized":
    case "notifications/cancelled":
      return null;
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOL_DEFS });
    case "tools/call": {
      if (!params || !params.name) return fail(-32602, "tools/call needs params.name");
      return reply(callTool(params.name, params.arguments || {}));
    }
    default:
      return isNotification ? null : fail(-32601, `Method not found: ${method}`);
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0", id: null,
      error: { code: -32700, message: "Parse error: line is not JSON" },
    }) + "\n");
    return;
  }
  const response = handle(message);
  if (response) process.stdout.write(JSON.stringify(response) + "\n");
});
