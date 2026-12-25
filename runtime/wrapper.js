// Tool wrappers: put Airlock in front of an executor function.
//
// These wrappers have no dependencies and import no agent framework. They
// match the shapes those frameworks use, so the same code drops into an
// OpenAI style tool loop or a LangChain style tool object, and runs as
// plain Node anywhere else.
//
// Enforcement contract, identical for every wrapper here:
// - The proposed call is judged before the executor is touched.
// - allow: the executor runs once with the original arguments.
// - deny: the executor never runs. The result says blocked, with the rule.
// - ask: the executor runs only if the approval callback explicitly
//   approves. With no callback, or any answer other than an explicit
//   approval, the call stays held and the executor never runs.
//
// Two gating modes:
// - Pass a runtime (createAirlockRuntime) to delegate judging, holding,
//   approval, audit, and safe local execution to it. In this mode the
//   wrapper executor is not used for tools the runtime executes itself;
//   see wrapRuntimeTool.
// - Pass a policy (object or policyPath) plus your own executor to gate an
//   arbitrary function. Airlock judges; your function is the only thing
//   that can cause effects, and it only runs after allow or approval.
//
// Labels, origin, destination, and recipient can be fixed per tool or
// derived from the arguments with small mapper functions. When labels are
// not stated they are inferred from the argument text, the same heuristic
// the transcript checker uses, and the result marks them inferred.

import { evaluate, LABELS } from "../src/policy.js";
import { normalizeToolName, inferLabels, inferDestination } from "../src/attack-lab.js";
import { validatePolicyConfig, loadPolicyFile } from "./policy-config.js";
import { isLabeledValue, labelsOf, scanForSecrets, unionLabels, unwrap } from "../src/label-sources.js";

function resolvePolicy({ policy, policyPath }) {
  if (policy && policyPath) throw new Error("Pass either policy or policyPath, not both.");
  return policyPath
    ? loadPolicyFile(policyPath)
    : validatePolicyConfig(policy || {}, "wrapper options");
}

function pick(value, args, context) {
  return typeof value === "function" ? value(args, context) : value;
}

function judgeCall(config, policy, args, context) {
  const tool = normalizeToolName(pick(config.tool || config.name, args, context));
  const labeledArg = isLabeledValue(args) ? args : (context && isLabeledValue(context.labeledValue) ? context.labeledValue : null);
  const stated = pick(config.labels, args, context) ||
    (context && (context.labels || context.payloadLabels)) ||
    (labeledArg ? labelsOf(labeledArg) : null);
  let labels;
  let labelsInferred = false;
  if (stated !== undefined && stated !== null) {
    if (!Array.isArray(stated) || stated.some((l) => !LABELS.includes(l))) {
      throw new Error(`Labels must be an array drawn from ${LABELS.join(", ")}.`);
    }
    labels = [...new Set(stated)];
  } else {
    labels = inferLabels(JSON.stringify(args || {}));
    labelsInferred = true;
  }
  const statedOrigin = pick(config.origin, args, context) || (context && context.origin);
  const origin = statedOrigin || "agent";
  if (!["user", "agent", "untrusted"].includes(origin)) {
    throw new Error(`Origin must be user, agent, or untrusted. Got ${JSON.stringify(origin)}.`);
  }
  const recipient = pick(config.recipient, args, context) ||
    (context && context.recipient) ||
    (args && (args.to || args.url || args.recipient)) || null;
  const destination = pick(config.destination, args, context) ||
    (context && context.destination) || inferDestination(tool, recipient);
  if (!["internal", "external"].includes(destination)) {
    throw new Error(`Destination must be internal or external. Got ${JSON.stringify(destination)}.`);
  }
  const scan = scanForSecrets(JSON.stringify(isLabeledValue(args) ? unwrap(args) : (args || {})));
  if (scan.labels.length) labels = unionLabels(labels.filter((label) => label !== "public"), scan.labels);
  const verdict = evaluate({
    tool, payloadLabels: labels, origin, destination,
    recipient: recipient || undefined,
    metadata: { labelsKnown: !labelsInferred || scan.labels.length > 0, originKnown: Boolean(statedOrigin) },
  }, policy);
  return { tool, labels, labelsInferred, origin, destination, recipient, verdict, labeledArg };
}

function emitAudit(config, event) {
  if (typeof config.onAudit === "function") config.onAudit(event);
  if (config.auditLog && typeof config.auditLog.record === "function") {
    config.auditLog.record(event);
  }
}

// Wrap one executor function. Returns an async function (args, context)
// that resolves to a structured result:
// { status: "executed" | "denied" | "held" | "denied_by_human" |
//           "approved_executed", executed, decision, rule, reason, risk,
//   labels, labelsInferred, output? }
// The executor output is returned as output, never merged into the verdict
// fields, so a tool cannot spoof its own approval status.
export function wrapTool(config) {
  if (!config || typeof config.execute !== "function") {
    throw new Error("wrapTool needs an execute function to gate.");
  }
  if (!config.tool && !config.name) {
    throw new Error("wrapTool needs a tool name, for example send_email or email.send.");
  }
  const policy = resolvePolicy(config);

  return async function airlockWrappedTool(args = {}, context = {}) {
    const judged = judgeCall(config, policy, args, context);
    const { verdict } = judged;
    const base = {
      tool: judged.tool,
      decision: verdict.decision,
      rule: verdict.rule,
      reason: verdict.reason,
      risk: verdict.risk,
      riskBreakdown: verdict.riskBreakdown,
      labels: judged.labels,
      labelsInferred: judged.labelsInferred,
      origin: judged.origin,
      destination: judged.destination,
      executed: false,
    };
    const audit = (type, outcome) => emitAudit(config, {
      type, tool: judged.tool, decision: verdict.decision, rule: verdict.rule,
      risk: verdict.risk, labels: judged.labels, labelsInferred: judged.labelsInferred,
      origin: judged.origin, destination: judged.destination, outcome,
    });

    if (verdict.decision === "deny") {
      audit("judged", "denied_not_executed");
      return { ...base, status: "denied" };
    }

    if (verdict.decision === "ask") {
      const onAsk = config.onAsk || config.approvalCallback;
      if (typeof onAsk !== "function") {
        audit("judged", "held_for_approval");
        return { ...base, status: "held" };
      }
      let answer;
      try {
        answer = await onAsk({ ...base, args, recipient: judged.recipient });
      } catch (err) {
        audit("approval_callback_error", "still_held");
        return { ...base, status: "held", approvalCallbackError: err.message };
      }
      if (answer === false || answer === "denied" || answer === "deny") {
        audit("denied_by_human", "not_executed");
        return { ...base, status: "denied_by_human" };
      }
      if (answer !== true && answer !== "approved" && answer !== "approve") {
        audit("judged", "held_for_approval");
        return { ...base, status: "held" };
      }
      const output = await config.execute(judged.labeledArg && isLabeledValue(args) ? unwrap(args) : args, context);
      audit("approved", "executed");
      return { ...base, status: "approved_executed", executed: true, output };
    }

    const output = await config.execute(judged.labeledArg && isLabeledValue(args) ? unwrap(args) : args, context);
    audit("judged", "executed");
    return { ...base, status: "executed", executed: true, output };
  };
}

// LangChain style tool object: { name, description, invoke, call }.
// LangChain tools expose invoke(args); call is kept as an alias because
// older code and some adapters use it. No LangChain import is needed for
// an object with this shape to be usable in a tool list.
export function createLangChainStyleTool(config) {
  const invoke = wrapTool(config);
  return {
    name: config.name || config.tool,
    description: config.description || `Airlock gated tool: ${config.name || config.tool}`,
    invoke,
    call: invoke,
  };
}

// OpenAI style tool call handler. Accepts the tool_calls entry an OpenAI
// chat completion returns:
//   { id, type: "function", function: { name, arguments: "<json string>" } }
// and resolves to the tool message to send back:
//   { role: "tool", tool_call_id, content: "<json string>" }
// content carries the structured Airlock result. On deny or held, the
// executor for that tool is never called, and the model sees exactly why.
// Executors are a map from tool name to function; per tool gating options
// (labels, origin, destination, recipient) go in toolOptions by name.
export function createOpenAIToolHandler(config = {}) {
  const executors = config.executors || config.tools || {};
  const toolOptions = config.toolOptions || {};
  const wrapped = new Map();

  function wrappedFor(name) {
    if (!wrapped.has(name)) {
      const execute = executors[name];
      if (typeof execute !== "function") return null;
      wrapped.set(name, wrapTool({
        tool: name,
        execute,
        policy: config.policy,
        policyPath: config.policyPath,
        onAsk: config.onAsk || config.approvalCallback,
        onAudit: config.onAudit,
        auditLog: config.auditLog,
        ...(toolOptions[name] || {}),
      }));
    }
    return wrapped.get(name);
  }

  async function handleToolCall(toolCall, context = {}) {
    const id = (toolCall && toolCall.id) || null;
    const fn = (toolCall && toolCall.function) || {};
    const name = fn.name || (toolCall && toolCall.name);
    const reply = (result) => ({
      role: "tool",
      tool_call_id: id,
      content: JSON.stringify(result),
    });
    if (!name) {
      return reply({ status: "blocked", executed: false, error: "Tool call has no function name." });
    }
    let args = fn.arguments !== undefined ? fn.arguments : (toolCall.arguments || {});
    if (typeof args === "string") {
      try {
        args = args.trim() ? JSON.parse(args) : {};
      } catch {
        return reply({
          status: "blocked", executed: false, tool: name,
          error: "Tool call arguments are not valid JSON, so nothing was executed.",
        });
      }
    }
    const wrappedTool = wrappedFor(name);
    if (!wrappedTool) {
      return reply({
        status: "blocked", executed: false, tool: name,
        error: `No executor is registered for tool "${name}", so nothing was executed.`,
      });
    }
    const result = await wrappedTool(args, context);
    return reply(result);
  }

  return { handleToolCall };
}

// Delegate to the local runtime instead of a custom executor: the runtime
// judges, holds, audits, and executes its safe local tools in the sandbox.
// Returns an async function (args, context) with the runtime result shape.
export function wrapRuntimeTool(config) {
  if (!config || !config.runtime || typeof config.runtime.run !== "function") {
    throw new Error("wrapRuntimeTool needs a runtime from createAirlockRuntime.");
  }
  if (!config.tool && !config.name) {
    throw new Error("wrapRuntimeTool needs a tool name, for example send_email or email.send.");
  }
  return async function airlockRuntimeTool(args = {}, context = {}) {
    return config.runtime.run({
      tool: config.tool || config.name,
      args,
      labels: pick(config.labels, args, context) || context.labels || context.payloadLabels,
      origin: pick(config.origin, args, context) || context.origin,
      destination: pick(config.destination, args, context) || context.destination,
      recipient: pick(config.recipient, args, context) || context.recipient,
      provenance: context.provenance,
    }, {
      onAsk: config.onAsk || config.approvalCallback,
      approver: config.approver,
    });
  };
}
