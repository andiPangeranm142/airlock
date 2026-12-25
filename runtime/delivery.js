// Optional outbound delivery adapters: an HTTP webhook and SMTP email.
//
// Both adapters are disabled by default and stay disabled until an operator
// explicitly enables them in configuration. Nothing in this module sends
// anything on import, and a disabled adapter refuses to send without
// opening a socket.
//
// Fail-closed rules shared by both adapters:
// - Unknown configuration fields are an error, never ignored. A typo in a
//   delivery config must stop the run, not quietly change where data goes.
// - Credentials are never written in configuration. Config names the
//   environment variables that hold them, and the values are read from the
//   environment at send time only.
// - Credential values are never logged, returned, or included in errors.
//   This module does no logging at all, error messages name hosts and
//   environment variables only, and response bodies are counted and
//   discarded rather than returned, so a server cannot echo a secret back
//   into a result or an audit trail.
// - Destinations are allowlisted exactly. The webhook checks the target
//   host or full URL against the allowlist before connecting and again on
//   every redirect. SMTP checks every recipient domain against its
//   allowlist before connecting.
// - Timeouts and size limits apply to every send.
//
// Known limits, stated plainly: hostname allowlisting does not pin DNS, so
// a hostile DNS answer for an allowlisted host is out of scope here; use
// HTTPS or implicit/STARTTLS SMTP so the peer still has to prove it holds a
// certificate for the allowlisted name. SMTP sends plain text only, with no
// attachments and no HTML part.

import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

export class DeliveryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "DeliveryError";
    this.code = code;
  }
}

export class DeliveryConfigError extends DeliveryError {
  constructor(message) {
    super("DELIVERY_CONFIG", message);
    this.name = "DeliveryConfigError";
  }
}

function configFail(detail) {
  throw new DeliveryConfigError(`Invalid delivery config: ${detail}`);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function checkKnownFields(section, value, known) {
  if (!isPlainObject(value)) configFail(`"${section}" must be an object.`);
  const unknown = Object.keys(value).filter((key) => !known.includes(key));
  if (unknown.length) {
    configFail(
      `"${section}" has unknown field${unknown.length > 1 ? "s" : ""} ` +
      `${unknown.map((k) => `"${k}"`).join(", ")}. Known fields: ${known.join(", ")}. ` +
      `Credentials belong in environment variables, never in this config.`);
  }
}

function boolField(section, value, field, fallback) {
  if (value[field] === undefined) return fallback;
  if (typeof value[field] !== "boolean") {
    configFail(`"${section}.${field}" must be true or false.`);
  }
  return value[field];
}

function intField(section, value, field, fallback, min, max) {
  if (value[field] === undefined) return fallback;
  const n = value[field];
  if (!Number.isInteger(n) || n < min || n > max) {
    configFail(`"${section}.${field}" must be an integer from ${min} to ${max}.`);
  }
  return n;
}

function stringArrayField(section, value, field) {
  if (value[field] === undefined) return [];
  if (!Array.isArray(value[field]) ||
      value[field].some((item) => typeof item !== "string" || !item.trim())) {
    configFail(`"${section}.${field}" must be an array of non-empty strings.`);
  }
  return value[field].map((item) => item.trim());
}

const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function envVarName(section, value, field) {
  if (value[field] === undefined) return null;
  if (typeof value[field] !== "string" || !ENV_VAR_RE.test(value[field])) {
    configFail(
      `"${section}.${field}" must be an environment variable name such as ` +
      `"AIRLOCK_WEBHOOK_TOKEN", not a credential value.`);
  }
  return value[field];
}

// Read a credential from the environment at send time. The error names the
// variable only, never any value.
function readCredential(env, name, purpose) {
  const value = env ? env[name] : undefined;
  if (typeof value !== "string" || value.length === 0) {
    throw new DeliveryError("DELIVERY_CREDENTIAL_MISSING",
      `Environment variable ${name} must be set to provide the ${purpose}. ` +
      `Delivery was not attempted.`);
  }
  return value;
}

// A plain hostname or IP literal: no scheme, port, path, or wildcard.
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

function normalizeHost(raw, what) {
  if (typeof raw !== "string") configFail(`${what} must be a string.`);
  let host = raw.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (net.isIP(host)) return host;
  if (!HOST_RE.test(host) || host.length > 253) {
    configFail(`${what} "${raw}" is not a plain hostname or IP address.`);
  }
  return host;
}

function isLoopbackHost(host) {
  return host === "localhost" || host === "::1" || host.startsWith("127.");
}

// ---------------------------------------------------------------- webhook

const WEBHOOK_FIELDS = [
  "enabled", "url", "allowedHosts", "allowedUrls", "method", "timeoutMs",
  "maxRequestBytes", "maxResponseBytes", "maxRedirects",
  "allowInsecureLoopbackHttp", "auth", "tls",
];
const WEBHOOK_AUTH_FIELDS = ["type", "envVar", "usernameEnvVar", "headerName"];
const WEBHOOK_METHODS = ["POST", "PUT", "PATCH"];
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function parseWebhookUrl(raw, what) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    configFail(`${what} is not a valid URL.`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    configFail(`${what} must use https (or http to a loopback host when explicitly allowed).`);
  }
  if (url.username || url.password) {
    configFail(`${what} must not embed credentials. Use auth environment variables.`);
  }
  if (url.hash) configFail(`${what} must not contain a fragment.`);
  return url;
}

// Exact host allowlist entries are "host" or "host:port". A bare host
// matches that host on the scheme default port only, so an allowlist entry
// can never silently cover a different service on another port.
function parseAllowedHost(entry) {
  const match = /^(\[[^\]]+\]|[^:]+)(?::([0-9]{1,5}))?$/.exec(entry.trim());
  if (!match) configFail(`"webhook.allowedHosts" entry "${entry}" is not host or host:port.`);
  const host = normalizeHost(match[1], `"webhook.allowedHosts" entry`);
  const port = match[2] === undefined ? null : Number(match[2]);
  if (port !== null && (port < 1 || port > 65535)) {
    configFail(`"webhook.allowedHosts" entry "${entry}" has an invalid port.`);
  }
  return { host, port };
}

function urlPort(url) {
  if (url.port) return Number(url.port);
  return url.protocol === "https:" ? 443 : 80;
}

function webhookUrlAllowed(cfg, url) {
  if (cfg.allowedUrls.length && !cfg.allowedUrls.includes(url.href)) return false;
  if (cfg.allowedHosts.length) {
    const host = normalizeHost(url.hostname, "webhook URL host");
    const port = urlPort(url);
    const hostOk = cfg.allowedHosts.some((entry) =>
      entry.host === host &&
      (entry.port === null
        ? port === (url.protocol === "https:" ? 443 : 80)
        : entry.port === port));
    if (!hostOk) return false;
  }
  return true;
}

function validateWebhookAuth(raw) {
  if (raw === undefined) return null;
  checkKnownFields("webhook.auth", raw, WEBHOOK_AUTH_FIELDS);
  const type = raw.type;
  if (!["bearer", "basic", "header"].includes(type)) {
    configFail(`"webhook.auth.type" must be "bearer", "basic", or "header".`);
  }
  const auth = { type, envVar: envVarName("webhook.auth", raw, "envVar") };
  if (!auth.envVar) {
    configFail(`"webhook.auth.envVar" is required: name the environment variable holding the credential.`);
  }
  if (type === "basic") {
    auth.usernameEnvVar = envVarName("webhook.auth", raw, "usernameEnvVar");
    if (!auth.usernameEnvVar) {
      configFail(`"webhook.auth.usernameEnvVar" is required for basic auth.`);
    }
  }
  if (type === "header") {
    if (typeof raw.headerName !== "string" || !HEADER_NAME_RE.test(raw.headerName)) {
      configFail(`"webhook.auth.headerName" must be a valid HTTP header name.`);
    }
    auth.headerName = raw.headerName;
  }
  return auth;
}

function validateWebhookConfig(raw) {
  const cfg = {
    enabled: false, url: null, allowedHosts: [], allowedUrls: [],
    method: "POST", timeoutMs: 10000, maxRequestBytes: 262144,
    maxResponseBytes: 65536, maxRedirects: 0,
    allowInsecureLoopbackHttp: false, auth: null, tlsCaEnvVar: null, tlsServername: null,
  };
  if (raw === undefined) return cfg;
  checkKnownFields("webhook", raw, WEBHOOK_FIELDS);
  cfg.enabled = boolField("webhook", raw, "enabled", false);
  cfg.allowInsecureLoopbackHttp =
    boolField("webhook", raw, "allowInsecureLoopbackHttp", false);
  cfg.timeoutMs = intField("webhook", raw, "timeoutMs", cfg.timeoutMs, 100, 60000);
  cfg.maxRequestBytes =
    intField("webhook", raw, "maxRequestBytes", cfg.maxRequestBytes, 1, 5242880);
  cfg.maxResponseBytes =
    intField("webhook", raw, "maxResponseBytes", cfg.maxResponseBytes, 0, 1048576);
  cfg.maxRedirects = intField("webhook", raw, "maxRedirects", 0, 0, 5);
  if (raw.method !== undefined) {
    if (!WEBHOOK_METHODS.includes(raw.method)) {
      configFail(`"webhook.method" must be one of ${WEBHOOK_METHODS.join(", ")}.`);
    }
    cfg.method = raw.method;
  }
  cfg.allowedHosts =
    stringArrayField("webhook", raw, "allowedHosts").map(parseAllowedHost);
  cfg.allowedUrls = stringArrayField("webhook", raw, "allowedUrls")
    .map((entry) => parseWebhookUrl(entry, `"webhook.allowedUrls" entry`).href);
  cfg.auth = validateWebhookAuth(raw.auth);
  if (raw.tls !== undefined) {
    checkKnownFields("webhook.tls", raw.tls, ["caEnvVar", "servername"]);
    cfg.tlsCaEnvVar = envVarName("webhook.tls", raw.tls, "caEnvVar");
    if (raw.tls.servername !== undefined) {
      cfg.tlsServername = normalizeHost(raw.tls.servername, `"webhook.tls.servername"`);
    }
  }

  if (raw.url !== undefined) {
    if (typeof raw.url !== "string" || !raw.url.trim()) {
      configFail(`"webhook.url" must be a non-empty string.`);
    }
    cfg.url = parseWebhookUrl(raw.url.trim(), `"webhook.url"`);
  }
  if (!cfg.enabled) return cfg;

  if (!cfg.url) configFail(`"webhook.url" is required when the webhook is enabled.`);
  if (!cfg.allowedHosts.length && !cfg.allowedUrls.length) {
    configFail(
      `the webhook is enabled but has no allowlist. Set "webhook.allowedHosts" ` +
      `and/or "webhook.allowedUrls" to the exact destination.`);
  }
  if (!webhookUrlAllowed(cfg, cfg.url)) {
    configFail(
      `"webhook.url" host ${cfg.url.hostname} does not match the configured ` +
      `allowlist. Refusing to enable a webhook to a non-allowlisted destination.`);
  }
  if (cfg.url.protocol === "http:" &&
      !(cfg.allowInsecureLoopbackHttp && isLoopbackHost(normalizeHost(cfg.url.hostname, "host")))) {
    configFail(
      `"webhook.url" must use https. Plain http is only allowed to a loopback ` +
      `host with "allowInsecureLoopbackHttp": true.`);
  }
  return cfg;
}

function validateCallerHeaders(headers, authHeaderName) {
  const out = {};
  if (headers === undefined) return out;
  if (!isPlainObject(headers)) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE", "Webhook headers must be an object.");
  }
  const reserved = new Set([
    "host", "content-length", "connection", "transfer-encoding", "te",
    "trailer", "upgrade", "proxy-authorization", "proxy-connection",
  ]);
  if (authHeaderName) reserved.add(authHeaderName.toLowerCase());
  for (const [name, value] of Object.entries(headers)) {
    if (!HEADER_NAME_RE.test(name) || reserved.has(name.toLowerCase())) {
      throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
        `Webhook header "${name}" is not allowed.`);
    }
    if (typeof value !== "string" || /[\r\n\0]/.test(value)) {
      throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
        `Webhook header "${name}" has an invalid value.`);
    }
    out[name] = value;
  }
  return out;
}

function webhookAuthHeader(cfg, env) {
  if (!cfg.auth) return null;
  const secret = readCredential(env, cfg.auth.envVar, "webhook credential");
  if (/[\r\n\0]/.test(secret)) {
    throw new DeliveryError("DELIVERY_CREDENTIAL_INVALID",
      `Environment variable ${cfg.auth.envVar} contains characters that cannot ` +
      `be sent in a header. Delivery was not attempted.`);
  }
  if (cfg.auth.type === "bearer") return { name: "authorization", value: `Bearer ${secret}` };
  if (cfg.auth.type === "header") return { name: cfg.auth.headerName, value: secret };
  const username = readCredential(env, cfg.auth.usernameEnvVar, "webhook username");
  if (/[\r\n\0:]/.test(username)) {
    throw new DeliveryError("DELIVERY_CREDENTIAL_INVALID",
      `Environment variable ${cfg.auth.usernameEnvVar} contains characters that ` +
      `cannot be used for basic auth. Delivery was not attempted.`);
  }
  const encoded = Buffer.from(`${username}:${secret}`, "utf8").toString("base64");
  return { name: "authorization", value: `Basic ${encoded}` };
}

// One HTTP request. The response body is counted and discarded, never
// returned. Resolves with status and the Location header, if any.
function webhookRequest(url, method, headers, body, deadline, maxResponseBytes, tlsOptions = {}) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === "https:" ? https : http;
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new DeliveryError("DELIVERY_TIMEOUT",
        `Webhook delivery to ${url.hostname} timed out before connecting.`));
      return;
    }
    const req = transport.request(url, { method, headers, ...tlsOptions }, (res) => {
      let bytes = 0;
      let tooLarge = false;
      res.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > maxResponseBytes && !tooLarge) {
          tooLarge = true;
          req.destroy(new DeliveryError("DELIVERY_RESPONSE_TOO_LARGE",
            `Webhook response from ${url.hostname} exceeded the ` +
            `${maxResponseBytes} byte limit and was discarded.`));
        }
      });
      res.on("end", () => {
        // The end event can race the destroy above when the whole body
        // arrives in one chunk, so the size check is repeated here.
        if (tooLarge || bytes > maxResponseBytes) {
          reject(new DeliveryError("DELIVERY_RESPONSE_TOO_LARGE",
            `Webhook response from ${url.hostname} exceeded the ` +
            `${maxResponseBytes} byte limit and was discarded.`));
          return;
        }
        resolve({
          status: res.statusCode,
          location: res.headers.location || null,
          responseBytes: bytes,
        });
      });
      res.on("error", (err) => reject(err instanceof DeliveryError ? err :
        new DeliveryError("DELIVERY_NETWORK",
          `Webhook response from ${url.hostname} failed (${err.code || "network error"}).`)));
    });
    req.setTimeout(remaining, () => {
      req.destroy(new DeliveryError("DELIVERY_TIMEOUT",
        `Webhook delivery to ${url.hostname} timed out.`));
    });
    req.on("error", (err) => reject(err instanceof DeliveryError ? err :
      new DeliveryError("DELIVERY_NETWORK",
        `Webhook delivery to ${url.hostname} failed (${err.code || "network error"}).`)));
    if (body && body.length) req.write(body);
    req.end();
  });
}

export function createWebhookAdapter(rawConfig, { env = process.env } = {}) {
  const cfg = validateWebhookConfig(rawConfig);

  async function send(payload, options = {}) {
    if (!cfg.enabled) {
      throw new DeliveryError("DELIVERY_DISABLED",
        "The webhook adapter is disabled. Enable it explicitly in delivery " +
        "config before sending. Nothing was sent.");
    }
    let body;
    if (Buffer.isBuffer(payload)) body = payload;
    else if (typeof payload === "string") body = Buffer.from(payload, "utf8");
    else {
      try {
        body = Buffer.from(JSON.stringify(payload ?? null), "utf8");
      } catch {
        throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
          "Webhook payload is not JSON serializable.");
      }
    }
    if (body.length > cfg.maxRequestBytes) {
      throw new DeliveryError("DELIVERY_MESSAGE_TOO_LARGE",
        `Webhook payload is ${body.length} bytes, over the ` +
        `${cfg.maxRequestBytes} byte limit. Nothing was sent.`);
    }
    const auth = webhookAuthHeader(cfg, env);
    const callerHeaders = validateCallerHeaders(options.headers, auth && auth.name);
    if (options.idempotencyKey !== undefined) {
      if (typeof options.idempotencyKey !== "string" ||
          !/^[A-Za-z0-9._:-]{1,200}$/.test(options.idempotencyKey)) {
        throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
          "Webhook idempotencyKey must be 1 to 200 characters of letters, digits, dot, underscore, colon, or hyphen.");
      }
      callerHeaders["idempotency-key"] = options.idempotencyKey;
    }

    const deadline = Date.now() + cfg.timeoutMs;
    let url = cfg.url;
    let method = cfg.method;
    let currentBody = body;
    let sendAuth = true;
    for (let redirects = 0;; redirects++) {
      // Re-check the allowlist and scheme on every hop, including the
      // first, so a redirect can never widen the destination set.
      if (!webhookUrlAllowed(cfg, url)) {
        throw new DeliveryError("DELIVERY_NOT_ALLOWLISTED",
          `Webhook destination host ${url.hostname} is not on the allowlist. ` +
          `Nothing was sent to it.`);
      }
      if (url.protocol === "http:" &&
          !(cfg.allowInsecureLoopbackHttp && isLoopbackHost(normalizeHost(url.hostname, "host")))) {
        throw new DeliveryError("DELIVERY_NOT_ALLOWLISTED",
          `Webhook destination host ${url.hostname} requires https. Nothing was sent to it.`);
      }
      const headers = {
        "content-type": "application/json",
        "user-agent": "airlock-delivery",
        ...callerHeaders,
      };
      if (currentBody && currentBody.length) {
        headers["content-length"] = String(currentBody.length);
      }
      if (auth && sendAuth) headers[auth.name] = auth.value;
      const tlsOptions = {};
      if (url.protocol === "https:") {
        tlsOptions.rejectUnauthorized = true;
        if (cfg.tlsServername) tlsOptions.servername = cfg.tlsServername;
        if (cfg.tlsCaEnvVar) {
          tlsOptions.ca = readCredential(env, cfg.tlsCaEnvVar, "webhook TLS CA certificate");
        }
      }
      const result = await webhookRequest(
        url, method, headers, currentBody, deadline, cfg.maxResponseBytes, tlsOptions);

      if ([301, 302, 303, 307, 308].includes(result.status) && result.location) {
        if (redirects >= cfg.maxRedirects) {
          throw new DeliveryError("DELIVERY_REDIRECT_REFUSED",
            `Webhook host ${url.hostname} replied with a redirect, and ` +
            `maxRedirects is ${cfg.maxRedirects}. The redirect was not followed.`);
        }
        let next;
        try {
          next = new URL(result.location, url);
        } catch {
          throw new DeliveryError("DELIVERY_REDIRECT_REFUSED",
            `Webhook host ${url.hostname} sent an invalid redirect. It was not followed.`);
        }
        if (next.username || next.password || next.hash) {
          throw new DeliveryError("DELIVERY_REDIRECT_REFUSED",
            `Webhook redirect from ${url.hostname} carries credentials or a ` +
            `fragment. It was not followed.`);
        }
        // Credentials never cross origins, even to an allowlisted host.
        if (next.origin !== url.origin) sendAuth = false;
        if (result.status === 303 || ((result.status === 301 || result.status === 302) && method === "POST")) {
          method = "GET";
          currentBody = null;
          delete callerHeaders["content-type"];
        }
        url = next;
        continue;
      }
      if (result.status < 200 || result.status >= 300) {
        throw new DeliveryError("DELIVERY_REJECTED",
          `Webhook host ${url.hostname} replied with HTTP ${result.status}. ` +
          `The response body was discarded.`);
      }
      return {
        delivered: true,
        adapter: "webhook",
        status: result.status,
        host: url.hostname,
        redirects,
        responseBytes: result.responseBytes,
      };
    }
  }

  return {
    enabled: cfg.enabled,
    send,
    // Operator-facing summary. Host and env var names only, never a
    // credential value or a full URL that might carry a signed query.
    describe() {
      return {
        adapter: "webhook",
        enabled: cfg.enabled,
        host: cfg.url ? cfg.url.hostname : null,
        method: cfg.method,
        allowedHostCount: cfg.allowedHosts.length,
        allowedUrlCount: cfg.allowedUrls.length,
        authType: cfg.auth ? cfg.auth.type : null,
        authEnvVar: cfg.auth ? cfg.auth.envVar : null,
        timeoutMs: cfg.timeoutMs,
        maxRedirects: cfg.maxRedirects,
      };
    },
  };
}

// ------------------------------------------------------------------- SMTP

const SMTP_FIELDS = [
  "enabled", "host", "port", "secure", "allowInsecurePlaintext",
  "allowInsecureTls", "from", "allowedRecipientDomains", "timeoutMs",
  "maxMessageBytes", "heloName", "auth", "tls",
];
const SMTP_AUTH_FIELDS = ["usernameEnvVar", "passwordEnvVar"];
const SMTP_TLS_FIELDS = ["servername", "caEnvVar"];
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
// Conservative addr-spec: one @, a dot-atom local part, a plain domain.
// Display names, quoted strings, and address literals are refused rather
// than parsed, which keeps header injection structurally impossible.
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

function validateEmail(value, what) {
  if (typeof value !== "string" || value.length > 254 ||
      /[\r\n\0\s<>]/.test(value) || !EMAIL_RE.test(value)) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      `${what} is not a plain email address. Display names and header ` +
      `characters are refused.`);
  }
  const domain = value.slice(value.lastIndexOf("@") + 1).toLowerCase();
  return { address: value, domain };
}

function validateSmtpConfig(raw) {
  const cfg = {
    enabled: false, host: null, port: null, secure: "starttls",
    allowInsecurePlaintext: false, allowInsecureTls: false,
    from: null, allowedRecipientDomains: [], timeoutMs: 15000,
    maxMessageBytes: 262144, heloName: "airlock.local",
    auth: null, tlsServername: null, tlsCaEnvVar: null,
  };
  if (raw === undefined) return cfg;
  checkKnownFields("smtp", raw, SMTP_FIELDS);
  cfg.enabled = boolField("smtp", raw, "enabled", false);
  cfg.allowInsecurePlaintext =
    boolField("smtp", raw, "allowInsecurePlaintext", false);
  cfg.allowInsecureTls = boolField("smtp", raw, "allowInsecureTls", false);
  cfg.timeoutMs = intField("smtp", raw, "timeoutMs", cfg.timeoutMs, 100, 60000);
  cfg.maxMessageBytes =
    intField("smtp", raw, "maxMessageBytes", cfg.maxMessageBytes, 1, 5242880);
  if (raw.secure !== undefined) {
    if (!["starttls", "implicit", "none"].includes(raw.secure)) {
      configFail(`"smtp.secure" must be "starttls", "implicit", or "none".`);
    }
    cfg.secure = raw.secure;
  }
  if (raw.host !== undefined) cfg.host = normalizeHost(raw.host, `"smtp.host"`);
  if (raw.port !== undefined) {
    cfg.port = intField("smtp", raw, "port", null, 1, 65535);
  }
  if (raw.heloName !== undefined) {
    cfg.heloName = normalizeHost(raw.heloName, `"smtp.heloName"`);
  }
  cfg.allowedRecipientDomains =
    stringArrayField("smtp", raw, "allowedRecipientDomains")
      .map((domain) => domain.toLowerCase());
  for (const domain of cfg.allowedRecipientDomains) {
    if (!DOMAIN_RE.test(domain)) {
      configFail(
        `"smtp.allowedRecipientDomains" entry "${domain}" is not a plain ` +
        `domain name. Wildcards are not supported.`);
    }
  }
  cfg.allowedRecipientDomains = [...new Set(cfg.allowedRecipientDomains)];
  if (raw.from !== undefined) {
    try {
      cfg.from = validateEmail(raw.from, `"smtp.from"`).address;
    } catch (err) {
      configFail(err.message);
    }
  }
  if (raw.auth !== undefined) {
    checkKnownFields("smtp.auth", raw.auth, SMTP_AUTH_FIELDS);
    const usernameEnvVar = envVarName("smtp.auth", raw.auth, "usernameEnvVar");
    const passwordEnvVar = envVarName("smtp.auth", raw.auth, "passwordEnvVar");
    if (!usernameEnvVar || !passwordEnvVar) {
      configFail(
        `"smtp.auth" needs both "usernameEnvVar" and "passwordEnvVar", naming ` +
        `the environment variables that hold the credentials.`);
    }
    cfg.auth = { usernameEnvVar, passwordEnvVar };
  }
  if (raw.tls !== undefined) {
    checkKnownFields("smtp.tls", raw.tls, SMTP_TLS_FIELDS);
    if (raw.tls.servername !== undefined) {
      cfg.tlsServername = normalizeHost(raw.tls.servername, `"smtp.tls.servername"`);
    }
    cfg.tlsCaEnvVar = envVarName("smtp.tls", raw.tls, "caEnvVar");
  }
  if (!cfg.enabled) return cfg;

  if (!cfg.host) configFail(`"smtp.host" is required when SMTP is enabled.`);
  if (!cfg.port) configFail(`"smtp.port" is required when SMTP is enabled.`);
  if (!cfg.from) configFail(`"smtp.from" is required when SMTP is enabled.`);
  if (!cfg.allowedRecipientDomains.length) {
    configFail(
      `SMTP is enabled but has no recipient allowlist. Set ` +
      `"smtp.allowedRecipientDomains" to the exact domains that may receive mail.`);
  }
  if (cfg.secure === "none" && !cfg.allowInsecurePlaintext) {
    configFail(
      `"smtp.secure": "none" sends mail and credentials in plaintext and ` +
      `requires "allowInsecurePlaintext": true as a separate explicit opt-in.`);
  }
  return cfg;
}

// Reject anything that could break out of a header line. Fail closed:
// no stripping, no folding of caller input.
function headerValue(value, what) {
  if (typeof value !== "string" || /[\r\n\0]/.test(value)) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      `${what} must be a single line without CR, LF, or NUL characters. ` +
      `Refusing to send a message with a possible header injection.`);
  }
  return value;
}

function encodeSubject(subject) {
  headerValue(subject, "Email subject");
  if (subject.length > 500) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      "Email subject is longer than 500 characters.");
  }
  if (/^[\x20-\x7e]*$/.test(subject)) return subject;
  // RFC 2047 encoded-word for non-ASCII subjects.
  const encoded = Buffer.from(subject, "utf8").toString("base64");
  return `=?UTF-8?B?${encoded}?=`;
}

function buildMessage(cfg, message, recipients) {
  if (!isPlainObject(message)) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE", "Email message must be an object.");
  }
  const unknown = Object.keys(message).filter((key) =>
    !["to", "subject", "text", "replyTo", "headers", "from"].includes(key));
  if (unknown.length) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      `Email message has unknown field${unknown.length > 1 ? "s" : ""} ` +
      `${unknown.map((k) => `"${k}"`).join(", ")}.`);
  }
  if (message.from !== undefined && message.from !== cfg.from) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      "Email from address is fixed by SMTP config and cannot be overridden per message.");
  }
  if (typeof message.text !== "string") {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      "Email text body is required and must be a string. HTML and attachments are not supported.");
  }
  if (message.text.includes("\0")) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
      "Email text body must not contain NUL characters.");
  }
  const subject = encodeSubject(
    typeof message.subject === "string" ? message.subject : "");
  if (!subject) {
    throw new DeliveryError("DELIVERY_INVALID_MESSAGE", "Email subject is required.");
  }
  const lines = [
    `From: ${cfg.from}`,
    `To: ${recipients.map((r) => r.address).join(", ")}`,
  ];
  if (message.replyTo !== undefined) {
    const replyTo = validateEmail(message.replyTo, "Email replyTo");
    if (!cfg.allowedRecipientDomains.includes(replyTo.domain)) {
      throw new DeliveryError("DELIVERY_NOT_ALLOWLISTED",
        `Email replyTo domain ${replyTo.domain} is not on the recipient ` +
        `domain allowlist. Nothing was sent.`);
    }
    lines.push(`Reply-To: ${replyTo.address}`);
  }
  if (message.headers !== undefined) {
    if (!isPlainObject(message.headers)) {
      throw new DeliveryError("DELIVERY_INVALID_MESSAGE", "Email headers must be an object.");
    }
    for (const [name, value] of Object.entries(message.headers)) {
      if (!/^X-[A-Za-z0-9-]{1,60}$/.test(name)) {
        throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
          `Email header "${name}" is not allowed. Only X- custom headers may be added.`);
      }
      lines.push(`${name}: ${headerValue(value, `Email header "${name}"`)}`);
    }
  }
  const fromDomain = cfg.from.slice(cfg.from.lastIndexOf("@") + 1);
  const messageId = `<${randomBytes(16).toString("hex")}@${fromDomain}>`;
  lines.push(
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    "MIME-Version: 1.0",
    'Content-Type: text/plain; charset="utf-8"',
    "Content-Transfer-Encoding: base64",
    "",
  );
  const body = Buffer.from(message.text, "utf8").toString("base64")
    .replace(/.{1,76}/g, "$&\r\n").replace(/\r\n$/, "");
  const raw = `${lines.join("\r\n")}\r\n${body}\r\n`;
  return { raw, messageId };
}

// Minimal SMTP client over net/tls. Replies are parsed for their code and
// EHLO extensions only; reply text is never copied into errors, because a
// server could echo submitted data back.
class SmtpSession {
  constructor(cfg, env) {
    this.cfg = cfg;
    this.env = env;
    this.socket = null;
    this.buffer = "";
    this.waiters = [];
    this.deadline = Date.now() + cfg.timeoutMs;
    this.stage = "connect";
  }

  fail(code, detail) {
    return new DeliveryError(code,
      `SMTP delivery via ${this.cfg.host} failed at ${this.stage}: ${detail}`);
  }

  attach(socket) {
    this.socket = socket;
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      this.buffer += chunk;
      if (this.buffer.length > 65536) {
        socket.destroy(this.fail("DELIVERY_RESPONSE_TOO_LARGE",
          "server reply exceeded the size limit."));
        return;
      }
      this.pump();
    });
    socket.on("error", (err) => this.rejectAll(
      err instanceof DeliveryError ? err :
        this.fail("DELIVERY_NETWORK", `connection error (${err.code || "network error"}).`)));
    socket.on("close", () => this.rejectAll(
      this.fail("DELIVERY_NETWORK", "connection closed unexpectedly.")));
  }

  rejectAll(err) {
    const waiters = this.waiters.splice(0);
    for (const waiter of waiters) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
  }

  pump() {
    try {
      for (;;) {
        const reply = this.tryParseReply();
        if (!reply || !this.waiters.length) return;
        const waiter = this.waiters.shift();
        clearTimeout(waiter.timer);
        waiter.resolve(reply);
      }
    } catch (err) {
      // A malformed reply must reject the waiting command, never crash
      // the process from inside a socket data handler.
      this.rejectAll(err);
    }
  }

  // Parse one complete (possibly multiline) SMTP reply, or null when more
  // data is needed. A malformed reply is a hard failure.
  tryParseReply() {
    const lines = this.buffer.split("\r\n");
    if (lines.length < 2) return null;
    const extensions = [];
    let code = null;
    for (let i = 0; i < lines.length - 1; i++) {
      const match = /^([0-9]{3})([ -])(.*)$/.exec(lines[i]);
      if (!match) {
        this.socket.destroy();
        throw this.fail("DELIVERY_PROTOCOL", "server sent a malformed reply.");
      }
      if (code === null) code = Number(match[1]);
      extensions.push(match[3]);
      if (match[2] === " ") {
        this.buffer = lines.slice(i + 1).join("\r\n");
        return { code, extensions };
      }
    }
    return null;
  }

  readReply() {
    const remaining = this.deadline - Date.now();
    if (remaining <= 0) {
      return Promise.reject(this.fail("DELIVERY_TIMEOUT", "timed out."));
    }
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        if (this.socket) this.socket.destroy();
        reject(this.fail("DELIVERY_TIMEOUT", "timed out waiting for the server."));
      }, remaining);
      this.waiters.push(waiter);
      try {
        this.pump();
      } catch (err) {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        clearTimeout(waiter.timer);
        reject(err);
      }
    });
  }

  async command(line, expectedCodes, stage) {
    this.stage = stage;
    // Command lines are built only from validated addresses, fixed verbs,
    // and base64 credentials, so none of them can contain a raw CR or LF.
    this.socket.write(`${line}\r\n`, "utf8");
    const reply = await this.readReply();
    if (!expectedCodes.includes(reply.code)) {
      throw this.fail("DELIVERY_REJECTED",
        `server replied with code ${reply.code}.`);
    }
    return reply;
  }

  tlsOptions(socket) {
    const options = {
      socket,
      rejectUnauthorized: !this.cfg.allowInsecureTls,
    };
    // The certificate must prove the exact host the operator configured.
    // Hostnames go in servername (SNI plus identity check). For an IP
    // host, SNI must not carry the address, so identity is checked
    // against the IP explicitly instead of Node's default name.
    if (this.cfg.tlsServername || !net.isIP(this.cfg.host)) {
      options.servername = this.cfg.tlsServername || this.cfg.host;
    } else {
      const host = this.cfg.host;
      options.checkServerIdentity = (_hostname, cert) =>
        tls.checkServerIdentity(host, cert);
    }
    if (this.cfg.tlsCaEnvVar) {
      options.ca = readCredential(this.env, this.cfg.tlsCaEnvVar, "SMTP TLS CA certificate");
    }
    return options;
  }

  upgradeToTls() {
    return new Promise((resolve, reject) => {
      const plain = this.socket;
      plain.removeAllListeners("data");
      plain.removeAllListeners("error");
      plain.removeAllListeners("close");
      this.buffer = "";
      const secure = tls.connect(this.tlsOptions(plain), () => {
        this.attach(secure);
        resolve();
      });
      secure.once("error", (err) => reject(
        this.fail("DELIVERY_TLS", `TLS handshake failed (${err.code || "TLS error"}).`)));
    });
  }

  async connect() {
    const cfg = this.cfg;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(this.fail("DELIVERY_TIMEOUT", "timed out connecting."));
      }, Math.max(1, this.deadline - Date.now()));
      const onError = (err) => {
        clearTimeout(timer);
        reject(this.fail("DELIVERY_NETWORK",
          `connection failed (${err.code || "network error"}).`));
      };
      if (cfg.secure === "implicit") {
        const socket = tls.connect(
          { ...this.tlsOptions(undefined), host: cfg.host, port: cfg.port },
          () => { clearTimeout(timer); this.attach(socket); resolve(); });
        socket.once("error", onError);
      } else {
        const socket = net.connect({ host: cfg.host, port: cfg.port }, () => {
          clearTimeout(timer);
          this.attach(socket);
          resolve();
        });
        socket.once("error", onError);
      }
    });
    this.stage = "greeting";
    const greeting = await this.readReply();
    if (greeting.code !== 220) {
      throw this.fail("DELIVERY_REJECTED",
        `server greeting had code ${greeting.code}.`);
    }
  }

  async ehlo() {
    const reply = await this.command(`EHLO ${this.cfg.heloName}`, [250], "EHLO");
    const extensions = new Map();
    for (const line of reply.extensions) {
      const [name, ...rest] = line.trim().split(/\s+/);
      if (name) extensions.set(name.toUpperCase(), rest.join(" ").toUpperCase());
    }
    return extensions;
  }

  async authenticate(extensions) {
    if (!this.cfg.auth) return;
    const username = readCredential(
      this.env, this.cfg.auth.usernameEnvVar, "SMTP username");
    const password = readCredential(
      this.env, this.cfg.auth.passwordEnvVar, "SMTP password");
    const mechanisms = (extensions.get("AUTH") || "").split(/\s+/).filter(Boolean);
    this.stage = "AUTH";
    if (mechanisms.includes("PLAIN")) {
      const token = Buffer.from(`\0${username}\0${password}`, "utf8").toString("base64");
      await this.command(`AUTH PLAIN ${token}`, [235], "AUTH");
    } else if (mechanisms.includes("LOGIN")) {
      await this.command("AUTH LOGIN", [334], "AUTH");
      await this.command(
        Buffer.from(username, "utf8").toString("base64"), [334], "AUTH");
      await this.command(
        Buffer.from(password, "utf8").toString("base64"), [235], "AUTH");
    } else {
      throw this.fail("DELIVERY_AUTH_UNSUPPORTED",
        "server offers neither AUTH PLAIN nor AUTH LOGIN, so credentials " +
        "were not sent.");
    }
  }

  async send(recipients, rawMessage) {
    const cfg = this.cfg;
    try {
      await this.connect();
      let extensions = await this.ehlo();
      if (cfg.secure === "starttls") {
        if (!extensions.has("STARTTLS")) {
          throw this.fail("DELIVERY_TLS",
            "server does not advertise STARTTLS. Refusing to continue " +
            "in plaintext; no credentials or message were sent.");
        }
        await this.command("STARTTLS", [220], "STARTTLS");
        this.stage = "STARTTLS";
        await this.upgradeToTls();
        extensions = await this.ehlo();
      }
      await this.authenticate(extensions);
      await this.command(`MAIL FROM:<${cfg.from}>`, [250], "MAIL FROM");
      for (const recipient of recipients) {
        await this.command(`RCPT TO:<${recipient.address}>`, [250, 251], "RCPT TO");
      }
      await this.command("DATA", [354], "DATA");
      this.stage = "message body";
      // Dot-stuff lines starting with a dot, then the terminator.
      const stuffed = rawMessage.replace(/\r\n\./g, "\r\n..");
      const replyPromise = this.readReply();
      this.socket.write(`${stuffed}.\r\n`, "utf8");
      const reply = await replyPromise;
      if (reply.code !== 250) {
        throw this.fail("DELIVERY_REJECTED",
          `server replied with code ${reply.code} after the message body.`);
      }
      try {
        await this.command("QUIT", [221], "QUIT");
      } catch {
        // The message was already accepted. A failed QUIT does not undo it.
      }
      return reply.code;
    } finally {
      if (this.socket) this.socket.destroy();
    }
  }
}

export function createSmtpAdapter(rawConfig, { env = process.env } = {}) {
  const cfg = validateSmtpConfig(rawConfig);

  async function sendEmail(message) {
    if (!cfg.enabled) {
      throw new DeliveryError("DELIVERY_DISABLED",
        "The SMTP adapter is disabled. Enable it explicitly in delivery " +
        "config before sending. Nothing was sent.");
    }
    const toList = Array.isArray(message && message.to)
      ? message.to
      : [message && message.to];
    if (!toList.length || toList.length > 20) {
      throw new DeliveryError("DELIVERY_INVALID_MESSAGE",
        "Email needs between 1 and 20 recipients.");
    }
    const recipients = toList.map((to) => validateEmail(to, "Email recipient"));
    for (const recipient of recipients) {
      if (!cfg.allowedRecipientDomains.includes(recipient.domain)) {
        throw new DeliveryError("DELIVERY_NOT_ALLOWLISTED",
          `Recipient domain ${recipient.domain} is not on the SMTP recipient ` +
          `domain allowlist. Nothing was sent.`);
      }
    }
    const { raw, messageId } = buildMessage(cfg, message, recipients);
    if (Buffer.byteLength(raw, "utf8") > cfg.maxMessageBytes) {
      throw new DeliveryError("DELIVERY_MESSAGE_TOO_LARGE",
        `Email message exceeds the ${cfg.maxMessageBytes} byte limit. ` +
        `Nothing was sent.`);
    }
    const session = new SmtpSession(cfg, env);
    const responseCode = await session.send(recipients, raw);
    return {
      delivered: true,
      adapter: "smtp",
      host: cfg.host,
      recipients: recipients.length,
      recipientDomains: [...new Set(recipients.map((r) => r.domain))],
      messageId,
      responseCode,
    };
  }

  return {
    enabled: cfg.enabled,
    sendEmail,
    describe() {
      return {
        adapter: "smtp",
        enabled: cfg.enabled,
        host: cfg.host,
        port: cfg.port,
        secure: cfg.secure,
        from: cfg.from,
        allowedRecipientDomains: [...cfg.allowedRecipientDomains],
        authUsernameEnvVar: cfg.auth ? cfg.auth.usernameEnvVar : null,
        timeoutMs: cfg.timeoutMs,
      };
    },
  };
}

// ------------------------------------------------------------ top level

const DELIVERY_FIELDS = ["webhook", "smtp"];

// Validate a whole delivery config and return a summary with both adapters
// present. With no config at all, both adapters are disabled.
export function validateDeliveryConfig(raw) {
  if (raw === undefined || raw === null) raw = {};
  checkKnownFields("delivery", raw, DELIVERY_FIELDS);
  const webhook = validateWebhookConfig(raw.webhook);
  const smtp = validateSmtpConfig(raw.smtp);
  return {
    webhook: { enabled: webhook.enabled },
    smtp: { enabled: smtp.enabled },
  };
}

// Parse delivery config JSON text. Invalid JSON is an error, never a
// fallback to a default that might send somewhere unintended.
export function parseDeliveryJson(text, source = "text") {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new DeliveryConfigError(
      `Invalid delivery config ${source}: not valid JSON (${err.message}).`);
  }
  validateDeliveryConfig(parsed);
  return parsed;
}

export function loadDeliveryConfigFile(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new DeliveryConfigError(
      `Cannot read delivery config file "${path}": ${err.message}`);
  }
  return parseDeliveryJson(text, `file "${path}"`);
}

// Build both adapters from one config object. Either adapter may be
// omitted, in which case it is disabled. The env option exists so tests
// and embedders can supply credentials without touching process.env;
// config itself still only names variables.
export function createDeliveryAdapters(rawConfig, { env = process.env } = {}) {
  const raw = rawConfig === undefined || rawConfig === null ? {} : rawConfig;
  checkKnownFields("delivery", raw, DELIVERY_FIELDS);
  return {
    webhook: createWebhookAdapter(raw.webhook, { env }),
    smtp: createSmtpAdapter(raw.smtp, { env }),
  };
}
