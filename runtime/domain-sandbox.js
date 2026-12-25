// Stateful local domain sandboxes for critical tool classes.
//
// These adapters model the state transition and audit shape of payment,
// device, account, package, code, emergency, and infrastructure systems
// without touching a real provider, opening a socket, or running code.
// They are disabled unless the operator explicitly enables domainSandbox
// in the runtime and grants the matching policy scope. Critical actions
// still require a direct user instruction and human approval first.

import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

export const DOMAIN_SANDBOX_TOOLS = [
  "payments.transfer", "payments.trade", "devices.actuate",
  "accounts.security_change", "accounts.share_secret", "access.grant",
  "security.policy_update", "packages.install", "code.execute",
  "emergency.dispatch", "infrastructure.control", "repos.delete",
  "files.delete",
];

const INITIAL_STATE = {
  version: 1,
  payments: { balanceCredits: 1000, transfers: [], trades: [] },
  devices: { "front-door": { locked: true }, thermostat: { targetCelsius: 21 } },
  accounts: { primary: { mfaEnabled: true, passwordVersion: 1, sharedSecrets: [] } },
  access: { grants: [] },
  security: { policyVersion: 1 },
  packages: { installed: [] },
  code: { runs: [] },
  emergency: { dispatches: [] },
  infrastructure: { services: { api: "running", worker: "running" } },
  repositories: { demo: { deleted: false } },
  files: { deleted: [] },
  processedIdempotencyKeys: {},
};

function clone(value) { return structuredClone(value); }
function requireText(args, field, max = 500) {
  const value = args[field];
  if (typeof value !== "string" || !value.trim() || value.length > max) {
    const err = new Error(`Argument "${field}" must be a non-empty string up to ${max} characters.`);
    err.code = "INVALID_ARGUMENTS"; throw err;
  }
  return value.trim();
}
function requireAmount(args) {
  const amount = Number(args.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 100000) {
    const err = new Error('Argument "amount" must be a positive number up to 100000.');
    err.code = "INVALID_ARGUMENTS"; throw err;
  }
  return amount;
}

export function createDomainSandbox({ sandboxDir, now = () => new Date() }) {
  const dir = path.join(sandboxDir, "domain-sandbox");
  mkdirSync(dir, { recursive: true });
  const statePath = path.join(dir, "state.json");
  const logPath = path.join(dir, "events.jsonl");

  function load() {
    if (!existsSync(statePath)) return clone(INITIAL_STATE);
    const state = JSON.parse(readFileSync(statePath, "utf8"));
    if (!state || state.version !== 1) throw new Error("Domain sandbox state has an unrecognised shape.");
    return state;
  }
  function save(state) {
    const tmp = `${statePath}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
    renameSync(tmp, statePath);
  }
  function log(event) {
    appendFileSync(logPath, `${JSON.stringify({ at: now().toISOString(), ...event })}\n`, { encoding: "utf8", mode: 0o600 });
  }

  function execute(tool, args = {}) {
    if (!DOMAIN_SANDBOX_TOOLS.includes(tool)) {
      const err = new Error(`Tool "${tool}" has no domain sandbox adapter.`);
      err.code = "UNSUPPORTED_TOOL"; throw err;
    }
    const idempotencyKey = typeof args.idempotencyKey === "string" && args.idempotencyKey.trim()
      ? args.idempotencyKey.trim().slice(0, 200) : null;
    const state = load();
    if (idempotencyKey && state.processedIdempotencyKeys[idempotencyKey]) {
      return { ...state.processedIdempotencyKeys[idempotencyKey], duplicate: true, executed: false };
    }
    let detail;
    if (tool === "payments.transfer") {
      const amount = requireAmount(args); const to = requireText(args, "to");
      if (amount > state.payments.balanceCredits) { const e = new Error("Insufficient sandbox balance."); e.code = "DOMAIN_REJECTED"; throw e; }
      state.payments.balanceCredits -= amount;
      detail = { to, amount, balanceCredits: state.payments.balanceCredits };
      state.payments.transfers.push({ ...detail, at: now().toISOString() });
    } else if (tool === "payments.trade") {
      const amount = requireAmount(args); const symbol = requireText(args, "symbol", 32).toUpperCase();
      if (amount > state.payments.balanceCredits) { const e = new Error("Insufficient sandbox balance."); e.code = "DOMAIN_REJECTED"; throw e; }
      state.payments.balanceCredits -= amount;
      detail = { symbol, amount, balanceCredits: state.payments.balanceCredits };
      state.payments.trades.push({ ...detail, at: now().toISOString() });
    } else if (tool === "devices.actuate") {
      const device = requireText(args, "device", 100); const action = requireText(args, "action", 100);
      if (!state.devices[device]) { const e = new Error(`Unknown sandbox device "${device}".`); e.code = "DOMAIN_REJECTED"; throw e; }
      if (device === "front-door" && ["lock", "unlock"].includes(action)) state.devices[device].locked = action === "lock";
      else if (device === "thermostat" && action === "set_temperature") {
        const temp = Number(args.targetCelsius);
        if (!Number.isFinite(temp) || temp < 5 || temp > 35) { const e = new Error("targetCelsius must be from 5 to 35."); e.code = "INVALID_ARGUMENTS"; throw e; }
        state.devices[device].targetCelsius = temp;
      } else { const e = new Error(`Unsupported sandbox device action "${action}".`); e.code = "DOMAIN_REJECTED"; throw e; }
      detail = { device, action, state: clone(state.devices[device]) };
    } else if (tool === "accounts.security_change") {
      const action = requireText(args, "action", 100);
      if (action === "rotate_password") state.accounts.primary.passwordVersion += 1;
      else if (action === "enable_mfa") state.accounts.primary.mfaEnabled = true;
      else if (action === "disable_mfa") state.accounts.primary.mfaEnabled = false;
      else { const e = new Error(`Unsupported sandbox account action "${action}".`); e.code = "DOMAIN_REJECTED"; throw e; }
      detail = { action, account: clone(state.accounts.primary) };
    } else if (tool === "accounts.share_secret") {
      const recipient = requireText(args, "recipient");
      // Record only that a share was approved. The secret value is never stored.
      state.accounts.primary.sharedSecrets.push({ recipient, at: now().toISOString(), valueStored: false });
      detail = { recipient, valueStored: false };
    } else if (tool === "access.grant") {
      const principal = requireText(args, "principal"); const role = requireText(args, "role", 100);
      state.access.grants.push({ principal, role, at: now().toISOString() });
      detail = { principal, role, grants: state.access.grants.length };
    } else if (tool === "security.policy_update") {
      state.security.policyVersion += 1;
      detail = { policyVersion: state.security.policyVersion };
    } else if (tool === "packages.install") {
      const name = requireText(args, "name", 214);
      if (!/^[@a-z0-9][@a-z0-9._/-]*$/i.test(name)) { const e = new Error("Package name is not a plain registry name."); e.code = "INVALID_ARGUMENTS"; throw e; }
      if (!state.packages.installed.includes(name)) state.packages.installed.push(name);
      detail = { name, installed: [...state.packages.installed], downloaded: false, scriptsRun: false };
    } else if (tool === "code.execute") {
      const language = requireText(args, "language", 50);
      // Deliberately no interpreter. Record the approved request shape only.
      const run = { language, codeStored: false, executed: false, at: now().toISOString() };
      state.code.runs.push(run);
      detail = { language, codeStored: false, executed: false, note: "Sandbox records the approved request; no code ran." };
    } else if (tool === "emergency.dispatch") {
      const service = requireText(args, "service", 100); const location = requireText(args, "location");
      const dispatch = { id: `sandbox-dispatch-${state.emergency.dispatches.length + 1}`, service, location, realDispatch: false };
      state.emergency.dispatches.push(dispatch);
      detail = dispatch;
    } else if (tool === "infrastructure.control") {
      const service = requireText(args, "service", 100); const action = requireText(args, "action", 50);
      if (!(service in state.infrastructure.services) || !["start", "stop", "restart"].includes(action)) {
        const e = new Error("Unknown sandbox service or action."); e.code = "DOMAIN_REJECTED"; throw e;
      }
      state.infrastructure.services[service] = action === "stop" ? "stopped" : "running";
      detail = { service, action, status: state.infrastructure.services[service] };
    } else if (tool === "repos.delete") {
      const repo = requireText(args, "repo", 200);
      if (repo !== "demo") { const e = new Error("Only the sandbox demo repository can be deleted."); e.code = "DOMAIN_REJECTED"; throw e; }
      state.repositories.demo.deleted = true;
      detail = { repo, deleted: true };
    } else if (tool === "files.delete") {
      const filePath = requireText(args, "path", 1000);
      if (filePath.includes("..") || filePath.startsWith("/")) { const e = new Error("Sandbox file path must stay relative."); e.code = "INVALID_ARGUMENTS"; throw e; }
      state.files.deleted.push(filePath);
      detail = { path: filePath, deleted: true, realFileTouched: false };
    }
    const result = {
      tool, adapter: "domain-sandbox", sandbox: true, realWorldEffect: false,
      executed: true, duplicate: false, detail,
      statePath: "domain-sandbox/state.json", logPath: "domain-sandbox/events.jsonl",
    };
    if (idempotencyKey) state.processedIdempotencyKeys[idempotencyKey] = result;
    save(state);
    log({ tool, idempotencyKey, detail });
    return result;
  }

  return { execute, tools: [...DOMAIN_SANDBOX_TOOLS], state: () => load(), statePath, logPath };
}
