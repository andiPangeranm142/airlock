// Custom policy loading for the Airlock CLI, MCP server, and local runtime.
//
// A policy file is a JSON object with any subset of the DEFAULT_POLICY
// fields. Provided fields replace the defaults; omitted fields keep them.
//
// Fail-closed contract: an unreadable file, invalid JSON, a non-object
// document, an unknown field, or a field with the wrong type or an invalid
// value raises PolicyConfigError. Nothing falls back to the default policy
// silently, because a typo in a security policy must stop the run, not
// quietly widen or narrow what the agent may do.

import { readFileSync } from "node:fs";
import { DEFAULT_POLICY, TOOLS } from "../src/policy.js";

export class PolicyConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "PolicyConfigError";
  }
}

const BOOLEAN_FIELDS = [
  "enforceCapabilities",
  "untrustedInstructionGuard",
  "criticalActionGuard",
  "guardedActionGuard",
  "unknownMetadataGuard",
  "blockSecretToSinks",
  "blockPiiToExternal",
  "askOnInternalToExternal",
  "redactInsteadOfBlock",
];

const DOMAIN_FIELDS = ["allowlistedDomains", "secretVaultDomains"];

export const POLICY_FIELDS = [
  ...BOOLEAN_FIELDS,
  "grantedScopes",
  ...DOMAIN_FIELDS,
  "riskAskThreshold",
];

const KNOWN_SCOPES = [...new Set(Object.values(TOOLS).map((tool) => tool.scope))];

// A plain hostname: labels of letters, digits, and inner hyphens. No scheme,
// no port, no path, no wildcard. Policy domains are matched exactly against
// recipient domains, so anything fancier is a configuration mistake.
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

function typeName(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function fail(source, detail) {
  throw new PolicyConfigError(`Invalid policy ${source}: ${detail}`);
}

function validateBoolean(source, field, value) {
  if (typeof value !== "boolean") {
    fail(source, `"${field}" must be true or false, got ${typeName(value)} (${JSON.stringify(value)}).`);
  }
  return value;
}

function validateStringArray(source, field, value) {
  if (!Array.isArray(value)) {
    fail(source, `"${field}" must be an array of strings, got ${typeName(value)}.`);
  }
  for (const item of value) {
    if (typeof item !== "string" || !item.trim()) {
      fail(source, `"${field}" must contain only non-empty strings, got ${JSON.stringify(item)}.`);
    }
  }
  return value.map((item) => item.trim());
}

function validateGrantedScopes(source, value) {
  const scopes = validateStringArray(source, "grantedScopes", value);
  for (const scope of scopes) {
    if (!KNOWN_SCOPES.includes(scope)) {
      fail(source,
        `"grantedScopes" contains unknown scope "${scope}". Known scopes: ${KNOWN_SCOPES.join(", ")}.`);
    }
  }
  return [...new Set(scopes)];
}

function validateDomains(source, field, value) {
  const domains = validateStringArray(source, field, value)
    .map((domain) => domain.toLowerCase());
  for (const domain of domains) {
    if (!DOMAIN_RE.test(domain)) {
      fail(source,
        `"${field}" contains "${domain}", which is not a plain domain name. ` +
        `Use a bare hostname such as "company.example", with no scheme, port, path, or wildcard.`);
    }
  }
  return [...new Set(domains)];
}

function validateThreshold(source, value) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    fail(source, `"riskAskThreshold" must be a number from 0 to 100, got ${typeName(value)} (${JSON.stringify(value)}).`);
  }
  if (value < 0 || value > 100) {
    fail(source, `"riskAskThreshold" must be from 0 to 100, got ${value}.`);
  }
  return value;
}

// Validate a parsed policy object and return a complete policy: the
// defaults with the validated overrides applied. Throws PolicyConfigError
// on the first problem found, naming the field and the expected shape.
export function validatePolicyConfig(input, source = "object") {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    fail(source, `top level must be a JSON object of policy fields, got ${typeName(input)}.`);
  }
  const unknown = Object.keys(input).filter((key) => !POLICY_FIELDS.includes(key));
  if (unknown.length) {
    fail(source,
      `unknown field${unknown.length > 1 ? "s" : ""} ${unknown.map((k) => `"${k}"`).join(", ")}. ` +
      `Known fields: ${POLICY_FIELDS.join(", ")}.`);
  }
  const policy = structuredClone(DEFAULT_POLICY);
  for (const field of BOOLEAN_FIELDS) {
    if (field in input) policy[field] = validateBoolean(source, field, input[field]);
  }
  if ("grantedScopes" in input) policy.grantedScopes = validateGrantedScopes(source, input.grantedScopes);
  for (const field of DOMAIN_FIELDS) {
    if (field in input) policy[field] = validateDomains(source, field, input[field]);
  }
  if ("riskAskThreshold" in input) {
    policy.riskAskThreshold = validateThreshold(source, input.riskAskThreshold);
  }
  return policy;
}

// Parse policy JSON text. Invalid JSON is an error, never a fallback.
export function parsePolicyJson(text, source = "text") {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    fail(source, `not valid JSON (${err.message}).`);
  }
  return validatePolicyConfig(parsed, source);
}

// Load and validate a policy file from disk. A missing or unreadable file
// is an error, never a fallback to defaults.
export function loadPolicyFile(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new PolicyConfigError(`Cannot read policy file "${path}": ${err.message}`);
  }
  return parsePolicyJson(text, `file "${path}"`);
}
