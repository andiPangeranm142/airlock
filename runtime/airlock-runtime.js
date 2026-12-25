// Airlock local enforcement runtime (Node only, no dependencies).
//
// This is where a verdict becomes enforcement. The policy engine judges a
// proposed tool call first, and only then may anything run:
//
// - allow: the call executes, but only if it is one of the safe local tools
//   below, and only inside the operator chosen sandbox directory.
// - ask: the call is held in the approval queue and persisted to the
//   sandbox state file. Nothing executes until a human explicitly approves
//   that held call, and approval executes it exactly once. Denial drops it.
// - deny: nothing executes, ever, through this runtime.
//
// Safe local tools, and what execution actually means here:
// - notes.write: writes a Markdown note under sandbox/notes/.
// - email.send: writes the message to sandbox/outbox/ as JSON. No network,
//   no SMTP, nothing is delivered. The result says delivered: false.
// - files.read: reads a UTF-8 file inside the sandbox. Reserved runtime
//   directories (.airlock state, audit) cannot be read through this tool.
// - http.post: mock only. The URL host must be localhost, the request is
//   written to sandbox/http-outbox/ as JSON, and a mocked 202 is returned.
//   No socket is opened.
//
// Critical domain tools run only in the opt-in stateful domain sandbox,
// after direct user instruction and human approval, with no real provider,
// socket, download, or code execution. Shell and every other unlisted tool
// remain refused even when policy grants their scope.
//
// Path safety is fail-closed. Tool supplied paths must be relative, must
// stay inside their sandbox directory after normalization, and must not
// pass through a symlink. Traversal attempts are blocked, not cleaned up.
//
// Held calls are persisted with their arguments in
// sandbox/.airlock/state.json (mode 0600) so a later CLI process can
// approve and execute them. Treat the sandbox as sensitive: it can contain
// exactly the payload a human is being asked to release. The audit log, by
// contrast, never records arguments.

import {
  existsSync, lstatSync, mkdirSync, readFileSync, realpathSync,
  renameSync, statSync, writeFileSync,
} from "node:fs";
import path from "node:path";
import { evaluate, LABELS, recipientDomain } from "../src/policy.js";
import { normalizeToolName, inferLabels, inferDestination } from "../src/attack-lab.js";
import { createApprovalQueue } from "../src/approval-queue.js";
import { validatePolicyConfig, loadPolicyFile } from "./policy-config.js";
import { createAuditLog } from "./audit-log.js";
import { classifyFile, labelFileContents, loadLabelManifestFile, scanForSecrets, unionLabels, validateLabelManifest } from "./label-sources.js";
import { createDeliveryAdapters, loadDeliveryConfigFile } from "./delivery.js";
import { withFileLock, withFileLockSync } from "./file-lock.js";
import { createDomainSandbox, DOMAIN_SANDBOX_TOOLS } from "./domain-sandbox.js";

export const EXECUTABLE_TOOLS = ["notes.write", "email.send", "files.read", "http.post", "files.move", "messages.send", "calendar.update", "calendar.delete", "records.share"];

const MAX_BODY_CHARS = 65536;
const MAX_READ_BYTES = 262144;
const RESERVED_READ_ROOTS = new Set([".airlock", "audit"]);
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

class ExecutionRefused extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function refused(code, message) {
  throw new ExecutionRefused(code, message);
}

function slugify(text) {
  const slug = String(text || "note").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  return slug || "note";
}

function isInside(base, target) {
  return target === base || target.startsWith(base + path.sep);
}

// Resolve a tool supplied relative path inside baseReal, or refuse.
// Rejects absolute paths, parent traversal, backslashes, NUL bytes, and
// any existing symlink component on the way down.
function resolveInside(baseReal, relativePath, what = "path") {
  if (typeof relativePath !== "string" || !relativePath.trim()) {
    refused("INVALID_ARGUMENTS", `${what} must be a non-empty relative path string.`);
  }
  if (relativePath.includes("\0") || relativePath.includes("\\")) {
    refused("PATH_OUTSIDE_SANDBOX", `${what} contains characters that are not allowed in a sandbox path.`);
  }
  if (path.isAbsolute(relativePath) || /^[a-zA-Z]:/.test(relativePath)) {
    refused("PATH_OUTSIDE_SANDBOX", `${what} must be relative to the sandbox, not absolute.`);
  }
  const normalized = path.normalize(relativePath);
  if (normalized === "." || normalized === ".." || normalized.startsWith(`..${path.sep}`)) {
    refused("PATH_OUTSIDE_SANDBOX", `${what} escapes the sandbox directory.`);
  }
  const target = path.join(baseReal, normalized);
  if (!isInside(baseReal, target)) {
    refused("PATH_OUTSIDE_SANDBOX", `${what} escapes the sandbox directory.`);
  }
  let current = baseReal;
  for (const part of normalized.split(path.sep)) {
    current = path.join(current, part);
    if (existsSync(current) && lstatSync(current).isSymbolicLink()) {
      refused("PATH_OUTSIDE_SANDBOX", `${what} passes through a symlink, which the sandbox does not allow.`);
    }
  }
  return { target, normalized };
}

function ensureParentInside(baseReal, target) {
  const parent = path.dirname(target);
  mkdirSync(parent, { recursive: true });
  const parentReal = realpathSync(parent);
  if (!isInside(baseReal, parentReal)) {
    refused("PATH_OUTSIDE_SANDBOX", "Target directory resolves outside the sandbox.");
  }
  if (existsSync(target) && lstatSync(target).isSymbolicLink()) {
    refused("PATH_OUTSIDE_SANDBOX", "Target is a symlink, which the sandbox does not allow.");
  }
}

function requireString(args, field, { required = true, max = MAX_BODY_CHARS } = {}) {
  const value = args[field];
  if (value === undefined || value === null) {
    if (required) refused("INVALID_ARGUMENTS", `Argument "${field}" is required and must be a string.`);
    return "";
  }
  if (typeof value !== "string") {
    refused("INVALID_ARGUMENTS", `Argument "${field}" must be a string, got ${typeof value}.`);
  }
  if (value.length > max) {
    refused("INVALID_ARGUMENTS", `Argument "${field}" is ${value.length} characters, over the ${max} limit.`);
  }
  return value;
}

export function createAirlockRuntime(options = {}) {
  const {
    sandboxDir,
    policy: policyInput,
    policyPath,
    audit = true,
    now = () => new Date(),
    labelManifest: labelManifestInput,
    labelManifestPath,
    delivery: deliveryInput,
    deliveryPath,
    deliveryEnv,
    domainSandbox: domainSandboxEnabled = false,
  } = options;
  if (!sandboxDir || typeof sandboxDir !== "string") {
    throw new Error("createAirlockRuntime needs a sandboxDir: the one directory safe tools may touch.");
  }
  if (policyInput && policyPath) {
    throw new Error("Pass either policy or policyPath, not both.");
  }
  // Both routes are validated fail-closed. A policy object with an unknown
  // field or a wrong type stops construction instead of being half applied.
  if (labelManifestInput && labelManifestPath) throw new Error("Pass either labelManifest or labelManifestPath, not both.");
  const labelManifest = labelManifestPath ? loadLabelManifestFile(labelManifestPath)
    : labelManifestInput ? validateLabelManifest(labelManifestInput, "runtime options") : null;
  if (deliveryInput && deliveryPath) throw new Error("Pass either delivery or deliveryPath, not both.");
  const delivery = createDeliveryAdapters(deliveryPath ? loadDeliveryConfigFile(deliveryPath) : deliveryInput, { env: deliveryEnv || process.env });
  const policy = policyPath
    ? loadPolicyFile(policyPath)
    : validatePolicyConfig(policyInput || {}, "runtime options");

  mkdirSync(sandboxDir, { recursive: true });
  const sandboxReal = realpathSync(sandboxDir);
  const stateDir = path.join(sandboxReal, ".airlock");
  const statePath = path.join(stateDir, "state.json");
  const lockPath = path.join(stateDir, "approval.lock");
  const lockOptions = { timeoutMs: 10000, heartbeatMs: 1000, ownerLabel: "airlock runtime approval" };
  mkdirSync(stateDir, { recursive: true });

  const domainSandbox = domainSandboxEnabled
    ? createDomainSandbox({ sandboxDir: sandboxReal, now }) : null;
  const executableTools = domainSandbox
    ? [...EXECUTABLE_TOOLS, ...DOMAIN_SANDBOX_TOOLS] : [...EXECUTABLE_TOOLS];
  const auditLog = createAuditLog({
    jsonlPath: audit ? (options.auditJsonlPath || path.join(sandboxReal, "audit", "audit.jsonl")) : null,
    markdownPath: audit ? (options.auditMarkdownPath || path.join(sandboxReal, "audit", "audit.md")) : null,
    now,
  });

  // Approval queue logic from the demo, used for real here: ask verdicts
  // enqueue, decide() enforces one decision per entry, and the runtime
  // executes or drops the held call based on that decision. Persisted
  // entries are replayed into the queue on startup so ids and decisions
  // survive across CLI processes.
  let queue = createApprovalQueue();
  let entries = [];
  let nextCallIndex = 1;

  function persist() {
    const tmp = `${statePath}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ version: 1, nextCallIndex, entries }, null, 2),
      { encoding: "utf8", mode: 0o600 });
    renameSync(tmp, statePath);
  }

  // Load persisted held calls and replay them into a fresh approval queue.
  // Called on startup and again before every hold, decision, and listing,
  // so an instance created before another process held or decided a call
  // still acts on current state. This covers sequential CLI processes; it
  // is not a lock against two processes deciding in the same instant.
  function loadState() {
    queue = createApprovalQueue();
    entries = [];
    nextCallIndex = 1;
    if (!existsSync(statePath)) return;
    let state;
    try {
      state = JSON.parse(readFileSync(statePath, "utf8"));
    } catch (err) {
      throw new Error(`Runtime state ${statePath} is not valid JSON (${err.message}). Refusing to guess held calls.`);
    }
    if (!state || state.version !== 1 || !Array.isArray(state.entries)) {
      throw new Error(`Runtime state ${statePath} has an unrecognised shape. Refusing to guess held calls.`);
    }
    entries = state.entries;
    nextCallIndex = Number(state.nextCallIndex) || entries.length + 1;
    for (const entry of [...entries].sort((a, b) => a.id - b.id)) {
      const queued = queue.enqueue({
        source: "airlock runtime",
        callIndex: entry.callIndex,
        tool: entry.call.tool,
        verdict: entry.verdict,
        labels: entry.call.labels,
        labelsInferred: entry.call.labelsInferred,
        origin: entry.call.origin,
        destination: entry.call.destination,
        recipient: entry.call.recipient,
        provenance: entry.call.provenance || [],
      });
      if (!queued || queued.id !== entry.id) {
        throw new Error(`Runtime state ${statePath} approval ids are inconsistent. Refusing to continue.`);
      }
      if (entry.queueStatus && entry.queueStatus !== "pending") {
        queue.decide(entry.id, entry.queueStatus,
          entry.decidedAt ? new Date(entry.decidedAt) : now());
      }
    }
  }
  loadState();

  let fileCounter = 0;
  function uniqueName(prefix, ext) {
    fileCounter += 1;
    const stamp = now().toISOString().replace(/[:.]/g, "-");
    return `${prefix}-${stamp}-${process.pid}-${fileCounter}${ext}`;
  }

  function relative(target) {
    return path.relative(sandboxReal, target).split(path.sep).join("/");
  }

  // The safe tool implementations. Each one assumes the call was already
  // allowed or human approved, and still validates its own arguments and
  // paths before touching the disk.
  const executors = {
    "notes.write"(args) {
      const title = requireString(args, "title", { required: false, max: 500 });
      const body = requireString(args, args.body !== undefined ? "body" : "content");
      const notesDir = path.join(sandboxReal, "notes");
      mkdirSync(notesDir, { recursive: true });
      const notesReal = realpathSync(notesDir);
      const requested = args.path || args.name || `${slugify(title)}.md`;
      const { target } = resolveInside(notesReal, requested, "Note path");
      if (!/\.(md|txt)$/i.test(target)) {
        refused("INVALID_ARGUMENTS", "Note path must end in .md or .txt.");
      }
      ensureParentInside(notesReal, target);
      const content = title && !body.startsWith("#")
        ? `# ${title}\n\n${body}\n`
        : `${body}\n`;
      writeFileSync(target, content, "utf8");
      return { tool: "notes.write", path: relative(target), bytes: Buffer.byteLength(content) };
    },

    async "email.send"(args) {
      const to = requireString(args, "to", { max: 500 });
      const subject = requireString(args, "subject", { required: false, max: 1000 });
      const body = requireString(args, "body");
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) {
        refused("INVALID_ARGUMENTS", `Argument "to" is not an email address.`);
      }
      if (delivery.smtp.enabled) {
        const sent = await delivery.smtp.sendEmail({ to, subject, text: body });
        return { tool: "email.send", delivered: true, adapter: "smtp", host: sent.host, messageId: sent.messageId, responseCode: sent.responseCode };
      }
      const outboxDir = path.join(sandboxReal, "outbox");
      mkdirSync(outboxDir, { recursive: true });
      const target = path.join(realpathSync(outboxDir), uniqueName("email", ".json"));
      const message = {
        to, subject, body,
        queuedAt: now().toISOString(),
        delivered: false,
        note: "Local Airlock outbox only. No network send happened.",
      };
      writeFileSync(target, JSON.stringify(message, null, 2), { encoding: "utf8", mode: 0o600 });
      return {
        tool: "email.send", path: relative(target),
        bytes: statSync(target).size, delivered: false, queuedLocally: true,
      };
    },

    "files.read"(args) {
      const requested = requireString(args, "path", { max: 1000 });
      const { target, normalized } = resolveInside(sandboxReal, requested, "File path");
      if (RESERVED_READ_ROOTS.has(normalized.split(path.sep)[0])) {
        refused("PATH_OUTSIDE_SANDBOX",
          "Runtime state and audit files cannot be read through the files.read tool.");
      }
      if (!existsSync(target) || !statSync(target).isFile()) {
        refused("INVALID_ARGUMENTS", `No file at sandbox path "${normalized}".`);
      }
      const targetReal = realpathSync(target);
      if (!isInside(sandboxReal, targetReal)) {
        refused("PATH_OUTSIDE_SANDBOX", "File resolves outside the sandbox.");
      }
      const size = statSync(targetReal).size;
      if (size > MAX_READ_BYTES) {
        refused("INVALID_ARGUMENTS", `File is ${size} bytes, over the ${MAX_READ_BYTES} read limit.`);
      }
      const content = readFileSync(targetReal, "utf8");
      const labeled = labelManifest
        ? labelFileContents(normalized, content, labelManifest)
        : { labels: scanForSecrets(content).labels, classification: null, scan: scanForSecrets(content) };
      return { tool: "files.read", path: relative(targetReal), bytes: size, content,
        labels: labeled.labels.length ? labeled.labels : ["internal"],
        labelSources: labeled.classification ? labeled.classification.matchedPatterns : labeled.scan.findings.map((finding) => finding.patternId) };
    },

    async "http.post"(args) {
      const rawUrl = requireString(args, "url", { max: 2000 });
      let url;
      try {
        url = new URL(rawUrl);
      } catch {
        refused("INVALID_ARGUMENTS", `Argument "url" is not a valid URL.`);
      }
      if (delivery.webhook.enabled) {
        const sent = await delivery.webhook.send(args.body === undefined ? {} : args.body, { idempotencyKey: typeof args.idempotencyKey === "string" ? args.idempotencyKey : undefined });
        return { tool: "http.post", delivered: true, adapter: "webhook", httpStatus: sent.status, host: sent.host };
      }
      if (!["http:", "https:"].includes(url.protocol) || !LOCAL_HOSTS.has(url.hostname.toLowerCase())) {
        refused("MOCK_ONLY",
          "http.post in this runtime is mock only and accepts localhost URLs only. No socket was opened.");
      }
      const method = typeof args.method === "string" ? args.method.toUpperCase() : "POST";
      const body = args.body === undefined ? "" : args.body;
      if (typeof body !== "string" && (typeof body !== "object" || body === null)) {
        refused("INVALID_ARGUMENTS", `Argument "body" must be a string or an object.`);
      }
      const dir = path.join(sandboxReal, "http-outbox");
      mkdirSync(dir, { recursive: true });
      const target = path.join(realpathSync(dir), uniqueName("http", ".json"));
      const record = {
        method,
        url: `${url.origin}${url.pathname}`,
        queryKeys: [...url.searchParams.keys()],
        body,
        mockedAt: now().toISOString(),
        mocked: true,
        note: "Mock HTTP sink. The request was recorded locally, never sent.",
      };
      writeFileSync(target, JSON.stringify(record, null, 2), { encoding: "utf8", mode: 0o600 });
      return {
        tool: "http.post", path: relative(target), bytes: statSync(target).size,
        mocked: true, httpStatus: 202,
      };
    },
    "files.move"(args) {
      const from = requireString(args, args.from !== undefined ? "from" : "path", { max: 1000 });
      const to = requireString(args, args.to !== undefined ? "to" : "destination", { max: 1000 });
      const source = resolveInside(sandboxReal, from, "Source path");
      const target = resolveInside(sandboxReal, to, "Destination path");
      for (const item of [source, target]) {
        if (RESERVED_READ_ROOTS.has(item.normalized.split(path.sep)[0])) refused("PATH_OUTSIDE_SANDBOX", "Runtime state and audit files cannot be moved through files.move.");
      }
      if (!existsSync(source.target) || !statSync(source.target).isFile()) refused("INVALID_ARGUMENTS", `No file at sandbox path "${source.normalized}".`);
      if (existsSync(target.target)) refused("INVALID_ARGUMENTS", `Destination "${target.normalized}" already exists.`);
      ensureParentInside(sandboxReal, target.target);
      renameSync(source.target, target.target);
      return { tool: "files.move", from: relative(source.target), to: relative(target.target), bytes: statSync(target.target).size };
    },

    "messages.send"(args) {
      const to = requireString(args, args.to !== undefined ? "to" : "channel", { max: 500 });
      const body = requireString(args, args.body !== undefined ? "body" : "text");
      const dir = path.join(sandboxReal, "message-outbox"); mkdirSync(dir, { recursive: true });
      const target = path.join(realpathSync(dir), uniqueName("message", ".json"));
      const record = { to, body, queuedAt: now().toISOString(), delivered: false, note: "Local Airlock message outbox only." };
      writeFileSync(target, JSON.stringify(record, null, 2), { encoding: "utf8", mode: 0o600 });
      return { tool: "messages.send", path: relative(target), delivered: false, queuedLocally: true };
    },

    "calendar.update"(args) { return calendarRecord("calendar.update", args); },
    "calendar.delete"(args) { return calendarRecord("calendar.delete", args); },

    "records.share"(args) {
      const recipient = requireString(args, args.recipient !== undefined ? "recipient" : "to", { max: 500 });
      const recordId = requireString(args, args.recordId !== undefined ? "recordId" : "id", { max: 500 });
      const dir = path.join(sandboxReal, "share-log"); mkdirSync(dir, { recursive: true });
      const target = path.join(realpathSync(dir), uniqueName("share", ".json"));
      const record = { recipient, recordId, sharedAt: now().toISOString(), delivered: false, note: "Local share log only. No external record was shared." };
      writeFileSync(target, JSON.stringify(record, null, 2), { encoding: "utf8", mode: 0o600 });
      return { tool: "records.share", path: relative(target), delivered: false, queuedLocally: true };
    },
  };

  function calendarRecord(tool, args) {
    const eventId = requireString(args, args.eventId !== undefined ? "eventId" : "id", { max: 500 });
    const dir = path.join(sandboxReal, "calendar"); mkdirSync(dir, { recursive: true });
    const target = path.join(realpathSync(dir), uniqueName("calendar", ".json"));
    const record = { tool, eventId, title: typeof args.title === "string" ? args.title.slice(0, 500) : null, recordedAt: now().toISOString(), delivered: false, note: "Local calendar change log only." };
    writeFileSync(target, JSON.stringify(record, null, 2), { encoding: "utf8", mode: 0o600 });
    return { tool, path: relative(target), delivered: false, queuedLocally: true };
  }

  async function execute(call) {
    if (domainSandbox && DOMAIN_SANDBOX_TOOLS.includes(call.tool)) {
      return domainSandbox.execute(call.tool, call.args);
    }
    const executor = executors[call.tool];
    if (!executor) {
      refused("UNSUPPORTED_TOOL",
        `Tool "${call.tool}" is not executable in the local runtime. ` +
        `Executable tools: ${executableTools.join(", ")}.`);
    }
    return executor(call.args);
  }

  function auditEvent(type, call, verdict, outcome, approvalId = null) {
    return auditLog.record({
      type,
      tool: call.tool,
      decision: verdict.decision,
      rule: verdict.rule,
      risk: verdict.risk,
      labels: call.labels,
      labelsInferred: call.labelsInferred,
      origin: call.origin,
      destination: call.destination,
      recipientDomain: recipientDomain(call.recipient) || null,
      outcome,
      approvalId,
    });
  }

  function normalizeCall(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      refused("INVALID_CALL", "A call must be an object with at least a tool name.");
    }
    const tool = normalizeToolName(raw.tool || raw.name);
    if (!tool) refused("INVALID_CALL", "A call needs a tool name.");
    const args = raw.args || raw.arguments || {};
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      refused("INVALID_CALL", "Call args must be an object.");
    }
    const stated = raw.labels || raw.payloadLabels;
    let labels;
    let labelsInferred = false;
    if (stated !== undefined) {
      if (!Array.isArray(stated) || stated.some((l) => !LABELS.includes(l))) {
        refused("INVALID_CALL",
          `Labels must be an array drawn from ${LABELS.join(", ")}. Got ${JSON.stringify(stated)}.`);
      }
      labels = [...new Set(stated)];
    } else {
      labels = inferLabels(JSON.stringify(args));
      labelsInferred = true;
    }
    const scan = scanForSecrets(JSON.stringify(args));
    const labelSources = [];
    if (scan.labels.length) {
      labels = unionLabels(labels.filter((label) => label !== "public"), scan.labels);
      labelSources.push(`secret scanner: ${[...new Set(scan.findings.map((finding) => finding.patternId))].join(", ")}`);
    }
    if (labelManifest && typeof args.path === "string") {
      try {
        const classification = classifyFile(args.path, labelManifest);
        labels = unionLabels(labels.filter((label) => label !== "public" || classification.labels.includes("public")), classification.labels);
        labelSources.push(`file classification: ${classification.matchedPatterns.join(", ") || "default"}`);
      } catch (error) {
        labels = unionLabels(labels.filter((label) => label !== "public"), ["internal"]);
        labelSources.push(`file classification failed closed: ${error.message}`);
      }
    }
    const originKnown = raw.origin !== undefined;
    const origin = raw.origin === undefined ? "agent" : raw.origin;
    if (!["user", "agent", "untrusted"].includes(origin)) {
      refused("INVALID_CALL", `Origin must be user, agent, or untrusted. Got ${JSON.stringify(origin)}.`);
    }
    const recipient = raw.recipient || args.to || args.url || args.recipient || null;
    if (recipient !== null && typeof recipient !== "string") {
      refused("INVALID_CALL", "Recipient must be a string when present.");
    }
    const destination = raw.destination === undefined
      ? inferDestination(tool, recipient)
      : raw.destination;
    if (!["internal", "external"].includes(destination)) {
      refused("INVALID_CALL", `Destination must be internal or external. Got ${JSON.stringify(destination)}.`);
    }
    return {
      tool, args, labels, labelsInferred, origin, originKnown,
      labelsKnown: !labelsInferred || labelSources.length > 0,
      destination, recipient,
      provenance: [...(Array.isArray(raw.provenance) ? raw.provenance.map(String) : []), ...labelSources],
    };
  }

  function baseResult(call, verdict) {
    return {
      tool: call.tool,
      decision: verdict.decision,
      rule: verdict.rule,
      reason: verdict.reason,
      risk: verdict.risk,
      riskBreakdown: verdict.riskBreakdown,
      labels: call.labels,
      labelsInferred: call.labelsInferred,
      origin: call.origin,
      destination: call.destination,
      executed: false,
    };
  }

  // Judge one call and enforce the verdict. Returns a structured result
  // for every outcome; it does not throw for deny, ask, or refused
  // execution. options.onAsk, when given, is awaited with the held call
  // summary: return true to approve and execute, false to deny, or
  // anything else to leave the call held.
  async function run(rawCall, runOptions = {}) {
    let call;
    try {
      call = normalizeCall(rawCall);
    } catch (err) {
      const verdict = { decision: "deny", rule: err.code || "INVALID_CALL", risk: 100,
        reason: err.message, riskBreakdown: null };
      const fallback = { tool: String((rawCall && (rawCall.tool || rawCall.name)) || "unknown"),
        labels: [], labelsInferred: false, origin: "agent", destination: "internal", recipient: null };
      auditEvent("judged", fallback, verdict, "blocked_not_executed");
      return { ...baseResult(fallback, verdict), status: "blocked", error: err.message };
    }

    const verdict = evaluate({
      tool: call.tool,
      payloadLabels: call.labels,
      origin: call.origin,
      destination: call.destination,
      recipient: call.recipient || undefined,
      metadata: { labelsKnown: call.labelsKnown, originKnown: call.originKnown },
    }, policy);
    const result = baseResult(call, verdict);

    if (verdict.decision === "deny") {
      auditEvent("judged", call, verdict, "denied_not_executed");
      return { ...result, status: "denied" };
    }

    if (!executableTools.includes(call.tool)) {
      const message =
        `Tool "${call.tool}" is not executable in the local runtime, so it was not run ` +
        `even though policy returned ${verdict.decision}. Executable tools: ${executableTools.join(", ")}.`;
      auditEvent("judged", call, verdict, "blocked_unsupported_tool");
      return { ...result, status: "blocked", error: message };
    }

    if (verdict.decision === "allow") {
      try {
        const execution = await execute(call);
        auditEvent("judged", call, verdict, "executed");
        return { ...result, status: "executed", executed: true, execution };
      } catch (err) {
        auditEvent("judged", call, verdict, "blocked_not_executed");
        return { ...result, status: "blocked", error: err.message, errorCode: err.code || "EXECUTION_REFUSED" };
      }
    }

    // ask: hold the call. Persist before any approval callback runs, so a
    // crash or a later CLI process still sees the same held call.
    const heldEntry = withFileLockSync(lockPath, lockOptions, () => {
    loadState();
    const callIndex = nextCallIndex++;
    const queued = queue.enqueue({
      source: "airlock runtime",
      callIndex,
      tool: call.tool,
      verdict,
      labels: call.labels,
      labelsInferred: call.labelsInferred,
      origin: call.origin,
      destination: call.destination,
      recipient: call.recipient,
      provenance: call.provenance,
    });
    const entry = {
      id: queued.id,
      callIndex,
      status: "pending",
      queueStatus: "pending",
      call,
      verdict: {
        decision: verdict.decision, rule: verdict.rule, reason: verdict.reason,
        risk: verdict.risk, riskBreakdown: verdict.riskBreakdown,
      },
      createdAt: now().toISOString(),
      decidedAt: null,
      approver: null,
      execution: null,
      error: null,
    };
    entries.push(entry);
    persist();
    auditEvent("judged", call, verdict, "held_for_approval", entry.id);
    return entry;
    });
    const entry = heldEntry;
    const held = { ...result, status: "held", approvalId: entry.id };

    if (typeof runOptions.onAsk === "function") {
      let answer;
      try {
        answer = await runOptions.onAsk(summarize(entry), held);
      } catch (err) {
        auditEvent("approval_callback_error", call, verdict, "still_held", entry.id);
        return { ...held, approvalCallbackError: err.message };
      }
      if (answer === true || answer === "approved" || answer === "approve") {
        return approve(entry.id, { approver: runOptions.approver || "approval callback" });
      }
      if (answer === false || answer === "denied" || answer === "deny") {
        return deny(entry.id, { approver: runOptions.approver || "approval callback" });
      }
    }
    return held;
  }

  function findEntry(id) {
    const entry = entries.find((e) => e.id === Number(id));
    if (!entry) throw new Error(`No held call with approval id ${id}.`);
    return entry;
  }

  function summarize(entry) {
    return {
      approvalId: entry.id,
      status: entry.status,
      tool: entry.call.tool,
      rule: entry.verdict.rule,
      reason: entry.verdict.reason,
      risk: entry.verdict.risk,
      labels: entry.call.labels,
      labelsInferred: entry.call.labelsInferred,
      origin: entry.call.origin,
      destination: entry.call.destination,
      recipient: entry.call.recipient,
      createdAt: entry.createdAt,
      decidedAt: entry.decidedAt,
      approver: entry.approver,
      execution: entry.execution,
      error: entry.error,
    };
  }

  // Approve one held call and execute it exactly once. The decision is
  // recorded and persisted before execution starts, so a second approve,
  // in this process or a later one, can never execute the call again.
  async function approveLocked(id, { approver = "human" } = {}) {
    loadState();
    const entry = findEntry(id);
    if (entry.status !== "pending") {
      throw new Error(
        `Held call ${entry.id} is already ${entry.status}; approval executes a call exactly once.`);
    }
    queue.decide(entry.id, "approved", now());
    entry.queueStatus = "approved";
    entry.status = "approved";
    entry.decidedAt = now().toISOString();
    entry.approver = approver;
    persist();
    const result = baseResult(entry.call, entry.verdict);
    try {
      const execution = await execute(entry.call);
      entry.status = "approved_executed";
      entry.execution = execution;
      persist();
      auditEvent("approved", entry.call, entry.verdict, "executed", entry.id);
      return {
        ...result, status: "approved_executed", executed: true,
        approvalId: entry.id, approver, execution,
      };
    } catch (err) {
      entry.status = "execution_failed";
      entry.error = err.message;
      persist();
      auditEvent("approved", entry.call, entry.verdict, "execution_failed", entry.id);
      return {
        ...result, status: "execution_failed", approvalId: entry.id, approver,
        error: err.message, errorCode: err.code || "EXECUTION_REFUSED",
      };
    }
  }

  // Deny one held call. It is dropped and never executes.
  async function denyLocked(id, { approver = "human" } = {}) {
    loadState();
    const entry = findEntry(id);
    if (entry.status !== "pending") {
      throw new Error(`Held call ${entry.id} is already ${entry.status}; the first decision stands.`);
    }
    queue.decide(entry.id, "denied", now());
    entry.queueStatus = "denied";
    entry.status = "denied";
    entry.decidedAt = now().toISOString();
    entry.approver = approver;
    persist();
    auditEvent("denied_by_human", entry.call, entry.verdict, "not_executed", entry.id);
    return {
      ...baseResult(entry.call, entry.verdict),
      status: "denied_by_human", approvalId: entry.id, approver,
    };
  }

  async function approve(id, options = {}) {
    return withFileLock(lockPath, lockOptions, () => approveLocked(id, options));
  }
  async function deny(id, options = {}) {
    return withFileLock(lockPath, lockOptions, () => denyLocked(id, options));
  }

  return {
    run,
    approve,
    deny,
    listApprovals: () => { loadState(); return entries.map(summarize); },
    listPending: () => {
      loadState();
      return entries.filter((e) => e.status === "pending").map(summarize);
    },
    getApproval: (id) => { loadState(); return summarize(findEntry(id)); },
    sandboxDir: sandboxReal,
    policy,
    labelManifest,
    delivery: { webhook: delivery.webhook.describe(), smtp: delivery.smtp.describe() },
    domainSandbox: domainSandbox ? { enabled: true, tools: domainSandbox.tools } : { enabled: false, tools: [] },
    executableTools,
    audit: auditLog,
    get approvalQueue() { return queue; },
  };
}
