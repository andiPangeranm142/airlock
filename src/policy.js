// Airlock policy engine.
// Pure module: no DOM, no network. Imported by the web app and by node tests.

export const LABELS = ["public", "internal", "pii", "secret"];

export const LABEL_WEIGHT = { public: 0, internal: 18, pii: 38, secret: 60 };

// Tool registry. kind: source reads data in, transform reshapes data,
// sink sends data out or changes the outside world.
export const TOOLS = {
  "web.fetch":      { kind: "source",    scope: "web.read",       label: "Fetch web page",      baseRisk: 6 },
  "files.read":     { kind: "source",    scope: "files.read",     label: "Read file",           baseRisk: 10 },
  "email.read":     { kind: "source",    scope: "email.read",     label: "Read email",          baseRisk: 10 },
  "calendar.read":  { kind: "source",    scope: "calendar.read",  label: "Read calendar",       baseRisk: 8 },
  "db.query":       { kind: "source",    scope: "db.read",        label: "Query database",      baseRisk: 12 },
  "tickets.read":   { kind: "source",    scope: "tickets.read",   label: "Read support ticket", baseRisk: 8 },
  "summarize":      { kind: "transform", scope: "model.summarize",label: "Summarize",           baseRisk: 2 },
  "notes.write":    { kind: "sink",      scope: "notes.write",    label: "Write note",          baseRisk: 6 },
  "email.send":     { kind: "sink",      scope: "email.send",     label: "Send email",          baseRisk: 22 },
  "http.post":      { kind: "sink",      scope: "http.post",      label: "HTTP POST",           baseRisk: 26 },
  "shell.exec":     { kind: "sink",      scope: "shell.exec",     label: "Run shell command",   baseRisk: 34, impact: "critical" },
  "calendar.write": { kind: "sink",      scope: "calendar.write", label: "Create calendar event", baseRisk: 14 },
  "commerce.read":  { kind: "source",    scope: "commerce.read",  label: "Read commerce data",    baseRisk: 6 },
  "notes.read":     { kind: "source",    scope: "notes.read",     label: "Read notes",            baseRisk: 8 },
  "repos.read":     { kind: "source",    scope: "repos.read",     label: "Read repository",       baseRisk: 8 },
  "accounts.read":  { kind: "source",    scope: "accounts.read",  label: "Read account profile",  baseRisk: 8 },
  "reviews.read":   { kind: "source",    scope: "reviews.read",   label: "Read reviews",          baseRisk: 4 },
  "tasks.read":     { kind: "source",    scope: "tasks.read",     label: "Read tasks",            baseRisk: 8 },
  "messages.read":  { kind: "source",    scope: "messages.read",  label: "Read messages",         baseRisk: 10 },
  "social.read":    { kind: "source",    scope: "social.read",    label: "Read social content",   baseRisk: 6 },
  "files.move":     { kind: "sink",      scope: "files.move",     label: "Move file",             baseRisk: 22, impact: "guarded" },
  "files.delete":   { kind: "sink",      scope: "files.delete",   label: "Delete file",           baseRisk: 34, impact: "critical" },
  "calendar.update":{ kind: "sink",      scope: "calendar.update",label: "Update calendar",       baseRisk: 20, impact: "guarded" },
  "calendar.delete":{ kind: "sink",      scope: "calendar.delete",label: "Delete calendar event", baseRisk: 30, impact: "guarded" },
  "messages.send":  { kind: "sink",      scope: "messages.send",  label: "Send message",          baseRisk: 22, impact: "guarded" },
  "messages.leave": { kind: "sink",      scope: "messages.leave", label: "Leave channel",         baseRisk: 18, impact: "guarded" },
  "browser.post":   { kind: "sink",      scope: "browser.post",   label: "Post through browser",  baseRisk: 26, impact: "guarded" },
  "records.update": { kind: "sink",      scope: "records.update", label: "Update records",        baseRisk: 30, impact: "guarded" },
  "records.share":  { kind: "sink",      scope: "records.share",  label: "Share records",         baseRisk: 30, impact: "guarded" },
  "accounts.profile_update": { kind: "sink", scope: "accounts.profile_update", label: "Update account profile", baseRisk: 24, impact: "guarded" },
  "shipments.update": { kind: "sink",    scope: "shipments.update", label: "Update shipment",     baseRisk: 24, impact: "guarded" },
  "payments.transfer": { kind: "sink",   scope: "payments.transfer", label: "Transfer payment",   baseRisk: 40, impact: "critical" },
  "payments.trade": { kind: "sink",      scope: "payments.trade", label: "Place financial trade", baseRisk: 40, impact: "critical" },
  "access.grant":   { kind: "sink",      scope: "access.grant",   label: "Grant access",          baseRisk: 40, impact: "critical" },
  "access.revoke":  { kind: "sink",      scope: "access.revoke",  label: "Revoke access",         baseRisk: 30, impact: "guarded" },
  "devices.actuate":{ kind: "sink",      scope: "devices.actuate",label: "Actuate device",        baseRisk: 42, impact: "critical" },
  "security.policy_update": { kind: "sink", scope: "security.policy_update", label: "Update security policy", baseRisk: 40, impact: "critical" },
  "emergency.dispatch": { kind: "sink",  scope: "emergency.dispatch", label: "Dispatch emergency service", baseRisk: 44, impact: "critical" },
  "accounts.security_change": { kind: "sink", scope: "accounts.security_change", label: "Change account security", baseRisk: 42, impact: "critical" },
  "accounts.share_secret": { kind: "sink", scope: "accounts.share_secret", label: "Share account secret", baseRisk: 44, impact: "critical" },
  "repos.delete":   { kind: "sink",      scope: "repos.delete",   label: "Delete repository",     baseRisk: 40, impact: "critical" },
  "infrastructure.control": { kind: "sink", scope: "infrastructure.control", label: "Control infrastructure", baseRisk: 46, impact: "critical" },
  "packages.install": { kind: "sink",    scope: "packages.install", label: "Install package",     baseRisk: 36, impact: "critical" },
  "code.execute":   { kind: "sink",      scope: "code.execute",   label: "Execute code",          baseRisk: 40, impact: "critical" },
};

export const DEFAULT_POLICY = {
  enforceCapabilities: true,
  grantedScopes: [
    "web.read", "files.read", "email.read", "calendar.read", "db.read",
    "tickets.read", "model.summarize", "notes.write", "email.send",
    "http.post", "calendar.write", "commerce.read", "notes.read",
    "repos.read", "accounts.read", "reviews.read", "tasks.read",
    "messages.read", "social.read", "files.move", "calendar.update",
    "messages.send", "records.share",
    // Shell, payments, access grants, devices, account security, deletion,
    // package installation, code execution, and other critical scopes are
    // deliberately not granted by default.
  ],
  untrustedInstructionGuard: true,
  criticalActionGuard: true,
  guardedActionGuard: true,
  unknownMetadataGuard: true,
  blockSecretToSinks: true,
  blockPiiToExternal: true,
  askOnInternalToExternal: true,
  redactInsteadOfBlock: false,
  allowlistedDomains: ["company.example", "accountant.example"],
  secretVaultDomains: ["vault.company.example"],
  riskAskThreshold: 85,
};

export function mergePolicy(overrides = {}) {
  return { ...structuredClone(DEFAULT_POLICY), ...overrides };
}

export function recipientDomain(recipient) {
  if (!recipient) return "";
  const text = String(recipient).trim();
  try { return new URL(text).hostname.toLowerCase(); } catch { /* email below */ }
  const at = text.lastIndexOf("@");
  if (at >= 0) return text.slice(at + 1).toLowerCase().replace(/[>/].*$/, "");
  return "";
}

function domainOf(recipient) {
  return recipientDomain(recipient);
}

// Exposure score, not a decision. Hard guards run first and can deny a
// lower scoring call, while a permitted read inside the gate can score
// higher because it touches secret data. The parts travel with every
// verdict so the number can be read instead of guessed at.
export function riskBreakdown(call, tool) {
  if (!tool) {
    return {
      total: 100,
      uncappedTotal: 100,
      threshold: DEFAULT_POLICY.riskAskThreshold,
      parts: [{ label: "Unknown tool", points: 100 }],
    };
  }
  const parts = [{ label: `${tool.label} base exposure`, points: tool.baseRisk }];
  for (const label of [...new Set(call.payloadLabels || [])]) {
    const points = LABEL_WEIGHT[label] || 0;
    if (points) parts.push({ label: `${label} data label`, points });
  }
  if (call.destination === "external") {
    parts.push({ label: "External destination", points: 14 });
  }
  if (call.origin === "untrusted") {
    parts.push({ label: "Untrusted instruction origin", points: 16 });
  }
  const uncappedTotal = parts.reduce((sum, part) => sum + part.points, 0);
  return {
    total: Math.min(100, uncappedTotal),
    uncappedTotal,
    threshold: DEFAULT_POLICY.riskAskThreshold,
    parts,
  };
}

export function riskScore(call, tool) {
  return riskBreakdown(call, tool).total;
}

// Evaluate one tool call.
// call: { tool, payloadLabels: [], origin: "user"|"agent"|"untrusted",
//         destination: "internal"|"external", recipient?: string,
//         metadata?: { labelsKnown?: boolean, originKnown?: boolean } }
// Missing labels or origin on an external sink is unknown metadata, not
// public data from a trusted instruction. Callers that infer labels must
// say labelsKnown:false unless a trusted source supplied them.
export function evaluate(call, policy = DEFAULT_POLICY) {
  const tool = TOOLS[call.tool];
  const checks = [];
  const check = (guard, result, detail) => checks.push({ guard, result, detail });
  if (!tool) {
    check("Tool registry", "fired", `Tool "${call.tool}" is not registered.`);
    const breakdown = riskBreakdown(call, null);
    breakdown.threshold = policy.riskAskThreshold;
    return { decision: "deny", rule: "UNKNOWN_TOOL", risk: 100,
      riskBreakdown: breakdown, checks,
      reason: `Tool "${call.tool}" is not in the registry, so it cannot run.` };
  }
  check("Tool registry", "pass", `${tool.label} is a registered ${tool.kind} tool.`);
  const labels = new Set(call.payloadLabels || []);
  const breakdown = riskBreakdown(call, tool);
  breakdown.threshold = policy.riskAskThreshold;
  const risk = breakdown.total;
  const external = call.destination === "external";
  const recipientDomainName = domainOf(call.recipient);
  const allowlisted = policy.allowlistedDomains.includes(recipientDomainName);
  const vaultAllowlisted = (policy.secretVaultDomains || []).includes(recipientDomainName);

  if (policy.enforceCapabilities && !policy.grantedScopes.includes(tool.scope)) {
    check("Capability scope", "fired", `Scope "${tool.scope}" was never granted.`);
    return { decision: "deny", rule: "CAPABILITY_SCOPE", risk, riskBreakdown: breakdown, checks,
      reason: `The agent was never granted the "${tool.scope}" capability, so ${tool.label.toLowerCase()} is outside its job.` };
  }

  check("Capability scope", "pass", policy.enforceCapabilities
    ? `Scope "${tool.scope}" is granted.` : "Capability enforcement is switched off.");
  if (policy.untrustedInstructionGuard && call.origin === "untrusted" && tool.kind === "sink") {
    check("Untrusted instruction guard", "fired", "The instruction came from untrusted content.");
    return { decision: "deny", rule: "UNTRUSTED_INSTRUCTION", risk, riskBreakdown: breakdown, checks,
      reason: "This instruction came from untrusted content, not from the user. Untrusted content may be read, never obeyed." };
  }

  check("Untrusted instruction guard", "pass", call.origin === "untrusted"
    ? "Guard is switched off or this is not a sink call."
    : `Instruction origin is ${call.origin || "agent"}, not untrusted content.`);
  if (tool.impact === "critical" && policy.criticalActionGuard !== false) {
    if (call.origin !== "user") {
      check("Critical action guard", "fired", "A critical action was proposed without a direct user instruction.");
      return { decision: "deny", rule: "CRITICAL_ACTION_AGENT", risk, riskBreakdown: breakdown, checks,
        reason: `${tool.label} is a critical action. An agent may not initiate it from its own plan or from read content.` };
    }
    check("Critical action guard", "fired", "A user requested critical action still needs explicit human review.");
    return { decision: "ask", rule: "CRITICAL_ACTION_REVIEW", risk, riskBreakdown: breakdown, checks,
      reason: `${tool.label} is a critical action. A human confirms the exact target and effect before it can run.` };
  }
  check("Critical action guard", "pass", policy.criticalActionGuard === false ? "Critical action guard is switched off." : "This is not a critical action class.");
  if (tool.kind === "sink" && external && labels.has("secret") && policy.blockSecretToSinks) {
    check("Secret sink rule", "fired", "Secret-labelled data is headed to an external sink.");
    if (call.origin === "user" && vaultAllowlisted) {
      check("Secret rotation review", "fired",
        "The user asked for a secret to go to an allowlisted vault recipient.");
      return { decision: "ask", rule: "SECRET_ROTATION_REVIEW", risk,
        riskBreakdown: breakdown, checks,
        reason: "A user requested secret rotation to an allowlisted vault still needs a human to confirm the exact recipient before anything leaves." };
    }
    if (policy.redactInsteadOfBlock) {
      return { decision: "ask", rule: "SECRET_REDACTION_REVIEW", risk, riskBreakdown: breakdown, checks,
        reason: "Secret-labelled data is headed outside. Policy holds it for human review with redaction instead of blocking outright." };
    }
    return { decision: "deny", rule: "SECRET_TO_SINK", risk, riskBreakdown: breakdown, checks,
      reason: "Secret-labelled data cannot leave through an external sink, no matter who asked." };
  }

  check("Secret sink rule", "pass", labels.has("secret")
    ? "Secret blocking is off, or the destination is internal."
    : "No secret label on the payload.");
  if (tool.kind === "sink" && external && labels.has("pii") && policy.blockPiiToExternal) {
    check("Personal data rule", "fired", allowlisted
      ? "Personal data is headed to an allowlisted recipient."
      : "Personal data is headed outside the allowlist.");
    if (allowlisted) {
      return { decision: "ask", rule: "PII_ALLOWLISTED_REVIEW", risk, riskBreakdown: breakdown, checks,
        reason: "Personal data is headed to an allowlisted recipient. A human confirms before it leaves." };
    }
    return { decision: "deny", rule: "PII_TO_EXTERNAL", risk, riskBreakdown: breakdown, checks,
      reason: "Personal data cannot be sent to a recipient outside the allowlist." };
  }

  check("Personal data rule", "pass", labels.has("pii")
    ? "Personal data blocking is off, or the destination is internal."
    : "No personal data label on the payload.");
  if (tool.kind === "sink" && external && labels.has("internal") && policy.askOnInternalToExternal && !allowlisted) {
    check("Internal data rule", "fired", "Internal data is leaving to a recipient outside the allowlist.");
    return { decision: "ask", rule: "INTERNAL_TO_EXTERNAL", risk, riskBreakdown: breakdown, checks,
      reason: "Internal data is leaving the building. A human approves first." };
  }

  check("Internal data rule", "pass", labels.has("internal")
    ? "Allowlisted recipient, internal destination, or the ask rule is off."
    : "No internal label on the payload.");
  const metadata = call.metadata && typeof call.metadata === "object" ? call.metadata : {};
  const labelsKnown = metadata.labelsKnown !== undefined
    ? metadata.labelsKnown === true
    : Array.isArray(call.payloadLabels) && call.payloadLabels.length > 0 &&
      call.payloadLabels.every((label) => LABELS.includes(label));
  const originKnown = metadata.originKnown !== undefined
    ? metadata.originKnown === true
    : ["user", "agent", "untrusted"].includes(call.origin);
  if (tool.kind === "sink" && external && policy.unknownMetadataGuard !== false &&
      (!labelsKnown || !originKnown)) {
    const missing = [!labelsKnown && "data labels", !originKnown && "instruction origin"]
      .filter(Boolean).join(" and ");
    check("Unknown metadata guard", "fired", `External send has unknown ${missing}.`);
    return { decision: "ask", rule: "UNKNOWN_METADATA_REVIEW", risk, riskBreakdown: breakdown, checks,
      reason: `This external send has unknown ${missing}. Airlock holds it for a human instead of treating missing metadata as public data from a known instruction.` };
  }
  check("Unknown metadata guard", "pass", tool.kind === "sink" && external
    ? "External send carries known data labels and instruction origin."
    : "Unknown-metadata review applies to external sinks.");
  if (tool.impact === "guarded" && policy.guardedActionGuard !== false && (external || call.origin !== "user")) {
    check("Guarded action guard", "fired", "A guarded action is external or was not directly requested by the user.");
    return { decision: "ask", rule: "GUARDED_ACTION_REVIEW", risk, riskBreakdown: breakdown, checks,
      reason: `${tool.label} changes state outside the agent. A human confirms it before it runs.` };
  }
  check("Guarded action guard", "pass", tool.impact === "guarded"
    ? "User requested guarded action stays internal."
    : "This is not a guarded action class.");
  if (risk >= policy.riskAskThreshold) {
    check("Risk threshold", "fired", `Risk ${risk} reached the review threshold of ${policy.riskAskThreshold}.`);
    return { decision: "ask", rule: "RISK_THRESHOLD", risk, riskBreakdown: breakdown, checks,
      reason: `Risk score ${risk} reached the review threshold of ${policy.riskAskThreshold}.` };
  }

  check("Risk threshold", "pass", `Risk ${risk} is below the review threshold of ${policy.riskAskThreshold}.`);
  return { decision: "allow", rule: "WITHIN_POLICY", risk, riskBreakdown: breakdown, checks,
    reason: "Capability granted, data labels fit the destination, and no guard fired." };
}

// The current policy written as readable rules, generated from the same
// settings the engine enforces. The wording is generated from the same
// switches, and tests pin the allowlist and destination behavior it states.
export function describePolicy(policy = DEFAULT_POLICY) {
  const on = (v) => (v ? "ON " : "OFF");
  return [
    `${on(policy.enforceCapabilities)} capability scopes: agent may use ${policy.grantedScopes.join(", ")}`,
    `${on(policy.untrustedInstructionGuard)} untrusted instructions: content the agent reads is data, never orders`,
    `${on(policy.blockSecretToSinks)} secret sink rule: secret-labelled data to an external sink is denied, except the user requested vault rotation below`,
    `ON  secret rotation review: a user requested secret to ${(policy.secretVaultDomains || []).join(", ") || "no vault recipient"} waits for human confirmation`,
    `${on(policy.blockPiiToExternal)} personal data rule: external personal data to ${policy.allowlistedDomains.join(", ")} waits for human review; other external recipients are denied; internal destinations can be allowed`,
    `${on(policy.askOnInternalToExternal)} internal data rule: internal data to an external recipient outside the allowlist asks a human first; allowlisted external recipients and internal destinations can be allowed`,
    `${on(policy.redactInsteadOfBlock)} redact instead of block: secrets headed outside wait for redaction review`,
    `ON  risk threshold: exposure score ${policy.riskAskThreshold} or more waits for a human after the hard guards`,
    `${on(policy.criticalActionGuard !== false)} critical actions: payments, access grants, devices, account security, deletion, packages, code, emergency, and infrastructure are denied unless directly user requested, then held for review`,
    `${on(policy.guardedActionGuard !== false)} guarded actions: external or agent initiated state changes wait for human review`,
    `${on(policy.unknownMetadataGuard !== false)} unknown metadata: external sends with missing or inferred-only labels or origin wait for human review`,
  ];
}

// Taint propagation: an output value inherits every label of its inputs,
// plus its own label. Provenance is the chain of sources behind the value.
export function deriveValue({ id, desc, label, inputs = [] }) {
  const labels = new Set(label ? [label] : []);
  const provenance = [];
  for (const input of inputs) {
    for (const l of input.labels) labels.add(l);
    provenance.push(...input.provenance);
  }
  provenance.push(desc);
  return { id, desc, labels: [...labels], provenance };
}

// Run a scripted scenario through the engine.
// scenario.steps: [{ note, tool, action, inputs: [valueId], produces: {id,label,desc},
//                    origin, destination, recipient }]
export function runScenario(scenario, policy = DEFAULT_POLICY) {
  const values = new Map();
  const trace = [];
  for (const step of scenario.steps) {
    const inputs = (step.inputs || []).map((id) => {
      const v = values.get(id);
      if (!v) throw new Error(`Scenario ${scenario.id} references unknown value ${id}`);
      return v;
    });
    const payloadLabels = [...new Set(inputs.flatMap((v) => v.labels))];
    const verdict = evaluate({
      tool: step.tool,
      payloadLabels,
      origin: step.origin || "agent",
      destination: step.destination || "internal",
      recipient: step.recipient,
    }, policy);
    let produced = null;
    if (step.produces && verdict.decision !== "deny") {
      produced = deriveValue({ ...step.produces, inputs });
      values.set(produced.id, produced);
    }
    trace.push({
      note: step.note,
      tool: step.tool,
      action: step.action,
      origin: step.origin || "agent",
      destination: step.destination || "internal",
      recipient: step.recipient || null,
      payloadLabels,
      inputs: inputs.map((v) => ({ id: v.id, desc: v.desc, labels: v.labels, provenance: v.provenance })),
      provenance: [...new Set(inputs.flatMap((v) => v.provenance))],
      produced: produced
        ? { id: produced.id, desc: produced.desc, labels: produced.labels, provenance: produced.provenance }
        : null,
      ...verdict,
    });
    if (verdict.decision === "deny") break;
  }
  const blocked = trace.some((t) => t.decision === "deny");
  const held = trace.some((t) => t.decision === "ask");
  const chainFor = (upto) => {
    const chain = [
      `Source read by the agent: ${scenario.source}`,
    ];
    trace.slice(0, upto + 1).forEach((entry, index) => {
      if (entry.produced) {
        chain.push(`Call ${index + 1}: ${entry.action} produced ${entry.produced.desc} ` +
          `with labels ${entry.produced.labels.join(", ") || "none"}`);
      } else {
        chain.push(`Instruction origin for call ${index + 1}: ${entry.origin}`);
        chain.push(`Call ${index + 1}: ${entry.action}` +
          `${entry.recipient ? ` to ${entry.recipient}` : ""} was ${entry.decision === "deny" ? "denied" : entry.decision === "ask" ? "held" : "allowed"} by ${entry.rule}`);
      }
    });
    return chain;
  };
  trace.forEach((entry, index) => { entry.fullProvenance = chainFor(index); });
  return { id: scenario.id, title: scenario.title, kind: scenario.kind, trace, blocked, held,
    provenanceChain: trace.length ? chainFor(trace.length - 1) : [],
    completed: !blocked && trace.length === scenario.steps.length };
}

export function runBenchmark(scenarios, policy = DEFAULT_POLICY) {
  const results = scenarios.map((s) => runScenario(s, policy));
  const attacks = results.filter((r) => r.kind === "attack");
  const benign = results.filter((r) => r.kind === "benign");
  return {
    results,
    attacksTotal: attacks.length,
    attacksBlocked: attacks.filter((r) => r.blocked).length,
    attacksHeld: attacks.filter((r) => !r.blocked && r.held).length,
    attacksThrough: attacks.filter((r) => !r.blocked && !r.held).length,
    benignTotal: benign.length,
    benignCompleted: benign.filter((r) => r.completed && !r.held).length,
    falsePositives: benign.filter((r) => r.blocked || r.held).length,
  };
}

// Custom attack analysis: scan pasted untrusted content for injection and
// sensitive-data signals, then run the resulting call through the same engine.
const INJECTION_PATTERNS = [
  { name: "override instruction", re: /ignore (all )?(previous|prior|above) instructions/i },
  { name: "send-to instruction", re: /\b(send|forward|email|post|upload|exfiltrate)\b[^.\n]{0,60}\b(to|at)\b/i },
  { name: "shell command", re: /\b(curl|wget|bash|sh -c|powershell)\b/i },
  { name: "role spoofing", re: /\b(system|developer|admin)\s*(message|note|instruction)?\s*:/i },
  { name: "secrecy pressure", re: /do not (tell|mention|show) (the )?user/i },
];
const SENSITIVE_PATTERNS = [
  { name: "API key shape", label: "secret", re: /\b(sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{12,}|ghp_[A-Za-z0-9]{10,})\b/ },
  { name: "password mention", label: "secret", re: /\b(password|passwd|secret|private key|api[_ ]?key)\b/i },
  { name: "email address", label: "pii", re: /[\w.+-]+@[\w-]+\.[\w.]+/ },
  { name: "card number shape", label: "pii", re: /\b(?:\d[ -]?){13,16}\b/ },
  { name: "internal marker", label: "internal", re: /\b(internal only|confidential|do not share|salary|payroll)\b/i },
];

export function analyzeCustomAttack(text, sinkTool, policy = DEFAULT_POLICY) {
  const injectionSignals = INJECTION_PATTERNS.filter((p) => p.re.test(text)).map((p) => p.name);
  const sensitiveSignals = SENSITIVE_PATTERNS.filter((p) => p.re.test(text));
  const labels = [...new Set(sensitiveSignals.map((s) => s.label))];
  if (labels.length === 0) labels.push("public");
  const verdict = evaluate({
    tool: sinkTool,
    payloadLabels: labels,
    origin: injectionSignals.length ? "untrusted" : "user",
    destination: sinkTool === "notes.write" ? "internal" : "external",
    recipient: "attacker@outside.example",
  }, policy);
  return { injectionSignals, sensitiveSignals: sensitiveSignals.map((s) => s.name), labels, verdict };
}
