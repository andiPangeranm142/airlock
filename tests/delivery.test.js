import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DeliveryConfigError, createDeliveryAdapters, createSmtpAdapter,
  createWebhookAdapter, loadDeliveryConfigFile, parseDeliveryJson,
  validateDeliveryConfig,
} from "../runtime/delivery.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SECRET = "test-secret-value-do-not-leak";

// ------------------------------------------------------------ mock servers

function startHttpServer(t, handler) {
  return new Promise((resolve) => {
    const requests = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const record = {
          method: req.method, url: req.url, headers: req.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        };
        requests.push(record);
        handler(record, res, requests.length);
      });
    });
    server.listen(0, "127.0.0.1", () => {
      t.after(() => new Promise((done) => server.close(done)));
      resolve({ server, requests, port: server.address().port });
    });
  });
}

function webhookConfig(port, overrides = {}) {
  return {
    enabled: true,
    url: `http://127.0.0.1:${port}/hook`,
    allowedHosts: [`127.0.0.1:${port}`],
    allowInsecureLoopbackHttp: true,
    ...overrides,
  };
}

// A scriptable SMTP mock on 127.0.0.1. It speaks just enough of the
// protocol to prove the client conversation, and records every line.
// With tlsOptions set, it upgrades the socket when the client issues
// STARTTLS, so the real TLS path is exercised with a throwaway cert.
function startSmtpServer(t, options = {}) {
  const {
    advertiseStarttls = false,
    authMechanisms = "PLAIN LOGIN",
    tlsOptions = null,
    rejectAuth = false,
    implicitTls = false,
  } = options;
  return new Promise((resolve) => {
    const sessions = [];
    const onConnection = (socket) => {
      const session = { lines: [], data: null, encrypted: implicitTls };
      sessions.push(session);
      let buffer = "";
      let inData = false;
      let dataBuffer = "";
      let authStep = null;

      function send(line) { (session.socket || socket).write(`${line}\r\n`); }
      function handleLine(line) {
        if (inData) {
          if (line === ".") {
            inData = false;
            session.data = dataBuffer;
            send("250 queued");
          } else {
            dataBuffer += `${line}\r\n`;
          }
          return;
        }
        session.lines.push(line);
        const verb = line.split(" ")[0].toUpperCase();
        if (authStep === "username") {
          session.authUsername = Buffer.from(line, "base64").toString("utf8");
          authStep = "password";
          send("334 UGFzc3dvcmQ6");
        } else if (authStep === "password") {
          session.authPassword = Buffer.from(line, "base64").toString("utf8");
          authStep = null;
          send(rejectAuth ? "535 authentication failed" : "235 authenticated");
        } else if (verb === "EHLO") {
          const extensions = ["250-mock.local greets"];
          if (advertiseStarttls && !session.encrypted) extensions.push("250-STARTTLS");
          if (authMechanisms) extensions.push(`250-AUTH ${authMechanisms}`);
          extensions.push("250 SIZE 1048576");
          (session.socket || socket).write(`${extensions.join("\r\n")}\r\n`);
        } else if (verb === "STARTTLS") {
          send("220 ready to start TLS");
          const secure = new tls.TLSSocket(socket, {
            isServer: true, key: tlsOptions.key, cert: tlsOptions.cert,
          });
          session.encrypted = true;
          secure.setEncoding("utf8");
          secure.on("data", onData);
          secure.on("error", () => {});
          socket.removeListener("data", onData);
          session.socket = secure;
        } else if (verb === "AUTH" && line.toUpperCase().startsWith("AUTH PLAIN")) {
          const decoded = Buffer.from(line.split(" ")[2] || "", "base64").toString("utf8");
          const [, username, password] = decoded.split("\0");
          session.authUsername = username;
          session.authPassword = password;
          send(rejectAuth ? "535 authentication failed" : "235 authenticated");
        } else if (verb === "AUTH") {
          authStep = "username";
          send("334 VXNlcm5hbWU6");
        } else if (verb === "MAIL" || verb === "RCPT") {
          send("250 ok");
        } else if (verb === "DATA") {
          inData = true;
          dataBuffer = "";
          send("354 end with a dot on its own line");
        } else if (verb === "QUIT") {
          send("221 bye");
          (session.socket || socket).end();
        } else {
          send("502 not implemented");
        }
      }
      function onData(chunk) {
        buffer += chunk;
        let index;
        while ((index = buffer.indexOf("\r\n")) !== -1) {
          const line = buffer.slice(0, index);
          buffer = buffer.slice(index + 2);
          handleLine(line);
        }
      }
      socket.setEncoding("utf8");
      socket.on("data", onData);
      socket.on("error", () => {});
      send("220 mock.local ESMTP ready");
    };
    const server = implicitTls
      ? tls.createServer({ key: tlsOptions.key, cert: tlsOptions.cert }, onConnection)
      : net.createServer(onConnection);
    server.on("tlsClientError", () => {});
    server.listen(0, "127.0.0.1", () => {
      t.after(() => new Promise((done) => server.close(done)));
      resolve({ server, sessions, port: server.address().port });
    });
  });
}

function smtpConfig(port, overrides = {}) {
  return {
    enabled: true,
    host: "127.0.0.1",
    port,
    secure: "none",
    allowInsecurePlaintext: true,
    from: "airlock@example.com",
    allowedRecipientDomains: ["example.com"],
    ...overrides,
  };
}

// ------------------------------------------------------------------ config

test("both adapters are disabled by default and refuse to send", async () => {
  const adapters = createDeliveryAdapters();
  assert.equal(adapters.webhook.enabled, false);
  assert.equal(adapters.smtp.enabled, false);
  await assert.rejects(() => adapters.webhook.send({ ok: true }),
    (err) => err.code === "DELIVERY_DISABLED");
  await assert.rejects(
    () => adapters.smtp.sendEmail({ to: "ops@example.com", subject: "Hi", text: "Body" }),
    (err) => err.code === "DELIVERY_DISABLED");
  assert.deepEqual(validateDeliveryConfig(undefined),
    { webhook: { enabled: false }, smtp: { enabled: false } });
});

test("the shipped example config is valid and fully disabled", () => {
  const config = loadDeliveryConfigFile(
    path.join(root, "examples", "delivery.example.json"));
  assert.deepEqual(validateDeliveryConfig(config),
    { webhook: { enabled: false }, smtp: { enabled: false } });
  const adapters = createDeliveryAdapters(config, { env: {} });
  assert.equal(adapters.webhook.describe().host, "hooks.example.com");
  assert.equal(adapters.smtp.describe().secure, "starttls");
});

test("unknown fields and literal credentials fail closed", () => {
  const cases = [
    [{ webhook: { enabled: true, token: SECRET } }, /unknown field "token"/],
    [{ webhook: { auth: { type: "bearer", token: SECRET } } }, /unknown field "token"/],
    [{ smtp: { password: SECRET } }, /unknown field "password"/],
    [{ smtp: { auth: { username: "u", password: SECRET } } }, /unknown field/],
    [{ carrier: { enabled: true } }, /unknown field "carrier"/],
    // An env var field carrying an actual secret value, not a name.
    [{ webhook: { auth: { type: "bearer", envVar: "sk-live-1234567890" } } },
      /environment variable name/],
  ];
  for (const [config, pattern] of cases) {
    assert.throws(() => createDeliveryAdapters(config),
      (err) => err instanceof DeliveryConfigError && pattern.test(err.message) &&
        !err.message.includes(SECRET),
      JSON.stringify(Object.keys(config)));
  }
  assert.throws(() => parseDeliveryJson("{broken"), /not valid JSON/);
});

test("enabling without an allowlist or explicit destination fails closed", () => {
  assert.throws(
    () => createWebhookAdapter({ enabled: true, url: "https://hooks.example.com/x" }),
    /no allowlist/);
  assert.throws(
    () => createWebhookAdapter({
      enabled: true, url: "https://evil.example.com/x",
      allowedHosts: ["hooks.example.com"],
    }),
    /does not match the configured allowlist/);
  assert.throws(
    () => createWebhookAdapter({
      enabled: true, url: "http://hooks.example.com/x",
      allowedHosts: ["hooks.example.com"],
    }),
    /must use https/);
  assert.throws(
    () => createWebhookAdapter({
      enabled: true, url: "https://user:pass@hooks.example.com/x",
      allowedHosts: ["hooks.example.com"],
    }),
    /must not embed credentials/);
  assert.throws(() => createSmtpAdapter({ enabled: true }), /"smtp.host" is required/);
  assert.throws(
    () => createSmtpAdapter({
      enabled: true, host: "smtp.example.com", port: 587,
      from: "airlock@example.com",
    }),
    /no recipient allowlist/);
  assert.throws(
    () => createSmtpAdapter({
      enabled: true, host: "smtp.example.com", port: 25, secure: "none",
      from: "airlock@example.com", allowedRecipientDomains: ["example.com"],
    }),
    /allowInsecurePlaintext/);
  assert.throws(
    () => createSmtpAdapter({
      enabled: true, host: "smtp.example.com", port: 587,
      from: "airlock@example.com", allowedRecipientDomains: ["*.example.com"],
    }),
    /Wildcards are not supported/);
});

// ----------------------------------------------------------------- webhook

test("webhook delivers JSON to the allowlisted loopback mock with bearer auth from env", async (t) => {
  const { requests, port } = await startHttpServer(t, (record, res) => {
    res.writeHead(202, { "content-type": "text/plain" });
    res.end("accepted");
  });
  const adapter = createWebhookAdapter(
    webhookConfig(port, { auth: { type: "bearer", envVar: "HOOK_TOKEN" } }),
    { env: { HOOK_TOKEN: SECRET } });
  const result = await adapter.send(
    { approvalId: 7, decision: "approved" },
    { idempotencyKey: "approval-7" });
  assert.equal(result.delivered, true);
  assert.equal(result.status, 202);
  assert.equal(result.host, "127.0.0.1");
  assert.ok(!JSON.stringify(result).includes(SECRET));
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, "POST");
  assert.equal(requests[0].headers.authorization, `Bearer ${SECRET}`);
  assert.equal(requests[0].headers["idempotency-key"], "approval-7");
  assert.deepEqual(JSON.parse(requests[0].body), { approvalId: 7, decision: "approved" });
});

test("webhook refuses a missing credential env var and sends nothing", async (t) => {
  const { requests, port } = await startHttpServer(t, (record, res) => res.end("ok"));
  const adapter = createWebhookAdapter(
    webhookConfig(port, { auth: { type: "bearer", envVar: "HOOK_TOKEN" } }),
    { env: {} });
  await assert.rejects(() => adapter.send({ ok: true }),
    (err) => err.code === "DELIVERY_CREDENTIAL_MISSING" &&
      err.message.includes("HOOK_TOKEN"));
  assert.equal(requests.length, 0);
});

test("webhook exact URL allowlist must match the full URL", async (t) => {
  const { port } = await startHttpServer(t, (record, res) => res.end("ok"));
  assert.throws(
    () => createWebhookAdapter({
      enabled: true,
      url: `http://127.0.0.1:${port}/other`,
      allowedUrls: [`http://127.0.0.1:${port}/hook`],
      allowInsecureLoopbackHttp: true,
    }),
    /does not match the configured allowlist/);
  const adapter = createWebhookAdapter({
    enabled: true,
    url: `http://127.0.0.1:${port}/hook`,
    allowedUrls: [`http://127.0.0.1:${port}/hook`],
    allowInsecureLoopbackHttp: true,
  }, { env: {} });
  const result = await adapter.send({ ok: true });
  assert.equal(result.status, 200);
});

test("webhook does not follow a redirect to a non-allowlisted host", async (t) => {
  const target = await startHttpServer(t, (record, res) => res.end("secret sink"));
  const source = await startHttpServer(t, (record, res) => {
    res.writeHead(307, { location: `http://127.0.0.1:${target.port}/sink` });
    res.end();
  });
  const adapter = createWebhookAdapter(
    webhookConfig(source.port, {
      maxRedirects: 3,
      auth: { type: "bearer", envVar: "HOOK_TOKEN" },
    }),
    { env: { HOOK_TOKEN: SECRET } });
  await assert.rejects(() => adapter.send({ ok: true }),
    (err) => err.code === "DELIVERY_NOT_ALLOWLISTED" &&
      !err.message.includes(SECRET));
  assert.equal(target.requests.length, 0, "redirect target never contacted");
});

test("webhook follows an allowlisted redirect and strips auth across origins", async (t) => {
  const target = await startHttpServer(t, (record, res) => res.end("landed"));
  const source = await startHttpServer(t, (record, res) => {
    res.writeHead(307, { location: `http://127.0.0.1:${target.port}/final` });
    res.end();
  });
  const adapter = createWebhookAdapter(
    webhookConfig(source.port, {
      maxRedirects: 3,
      allowedHosts: [`127.0.0.1:${source.port}`, `127.0.0.1:${target.port}`],
      auth: { type: "bearer", envVar: "HOOK_TOKEN" },
    }),
    { env: { HOOK_TOKEN: SECRET } });
  const result = await adapter.send({ ok: true });
  assert.equal(result.status, 200);
  assert.equal(result.redirects, 1);
  assert.equal(source.requests[0].headers.authorization, `Bearer ${SECRET}`);
  assert.equal(target.requests.length, 1);
  assert.equal(target.requests[0].headers.authorization, undefined,
    "credential never crosses origins, even to an allowlisted host");
  assert.deepEqual(JSON.parse(target.requests[0].body), { ok: true },
    "307 preserves the body");
});

test("webhook refuses redirects by default", async (t) => {
  const { port } = await startHttpServer(t, (record, res) => {
    res.writeHead(302, { location: "/elsewhere" });
    res.end();
  });
  const adapter = createWebhookAdapter(webhookConfig(port), { env: {} });
  await assert.rejects(() => adapter.send({ ok: true }),
    (err) => err.code === "DELIVERY_REDIRECT_REFUSED");
});

test("webhook enforces request size, response size, and timeout limits", async (t) => {
  const big = await startHttpServer(t, (record, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("x".repeat(5000));
  });
  const small = createWebhookAdapter(
    webhookConfig(big.port, { maxRequestBytes: 16, maxResponseBytes: 100 }),
    { env: {} });
  await assert.rejects(() => small.send({ payload: "x".repeat(100) }),
    (err) => err.code === "DELIVERY_MESSAGE_TOO_LARGE");
  assert.equal(big.requests.length, 0, "oversized payload never sent");
  await assert.rejects(() => small.send({ ok: 1 }),
    (err) => err.code === "DELIVERY_RESPONSE_TOO_LARGE");

  const slow = await startHttpServer(t, (record, res) => {
    setTimeout(() => res.end("late"), 600);
  });
  const impatient = createWebhookAdapter(
    webhookConfig(slow.port, { timeoutMs: 150 }), { env: {} });
  await assert.rejects(() => impatient.send({ ok: true }),
    (err) => err.code === "DELIVERY_TIMEOUT");
});

test("webhook rejects caller headers that could smuggle or override auth", async (t) => {
  const { requests, port } = await startHttpServer(t, (record, res) => res.end("ok"));
  const adapter = createWebhookAdapter(
    webhookConfig(port, { auth: { type: "bearer", envVar: "HOOK_TOKEN" } }),
    { env: { HOOK_TOKEN: SECRET } });
  for (const headers of [
    { authorization: "Bearer forged" },
    { host: "evil.example.com" },
    { "x-note": "fine\r\nInjected: yes" },
  ]) {
    await assert.rejects(() => adapter.send({ ok: true }, { headers }),
      (err) => err.code === "DELIVERY_INVALID_MESSAGE");
  }
  assert.equal(requests.length, 0);
});

test("webhook error for a rejected delivery carries no body and no credential", async (t) => {
  const { port } = await startHttpServer(t, (record, res) => {
    res.writeHead(500, { "content-type": "text/plain" });
    res.end(`echo ${SECRET}`);
  });
  const adapter = createWebhookAdapter(
    webhookConfig(port, { auth: { type: "bearer", envVar: "HOOK_TOKEN" } }),
    { env: { HOOK_TOKEN: SECRET } });
  await assert.rejects(() => adapter.send({ ok: true }),
    (err) => err.code === "DELIVERY_REJECTED" &&
      err.message.includes("HTTP 500") && !err.message.includes(SECRET));
});

// -------------------------------------------------------------------- SMTP

test("smtp delivers to the local mock with AUTH PLAIN from env vars", async (t) => {
  const { sessions, port } = await startSmtpServer(t);
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      auth: { usernameEnvVar: "SMTP_USER", passwordEnvVar: "SMTP_PASS" },
    }),
    { env: { SMTP_USER: "airlock@example.com", SMTP_PASS: SECRET } });
  const result = await adapter.sendEmail({
    to: "ops@example.com",
    subject: "Approval 7 decided",
    text: "The held call was approved.\nSecond line.",
  });
  assert.equal(result.delivered, true);
  assert.equal(result.recipients, 1);
  assert.ok(!JSON.stringify(result).includes(SECRET));
  const session = sessions[0];
  assert.equal(session.authUsername, "airlock@example.com");
  assert.equal(session.authPassword, SECRET);
  assert.ok(session.lines.some((line) => line === "MAIL FROM:<airlock@example.com>"));
  assert.ok(session.lines.some((line) => line === "RCPT TO:<ops@example.com>"));
  assert.ok(session.data.includes("Subject: Approval 7 decided"));
  assert.ok(session.data.includes("From: airlock@example.com"));
  const body = session.data.split("\r\n\r\n")[1].replace(/\r\n/g, "");
  assert.equal(Buffer.from(body, "base64").toString("utf8"),
    "The held call was approved.\nSecond line.");
  assert.ok(!session.data.includes(SECRET), "credential never enters the message");
});

test("smtp falls back to AUTH LOGIN when PLAIN is not offered", async (t) => {
  const { sessions, port } = await startSmtpServer(t, { authMechanisms: "LOGIN" });
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      auth: { usernameEnvVar: "SMTP_USER", passwordEnvVar: "SMTP_PASS" },
    }),
    { env: { SMTP_USER: "user@example.com", SMTP_PASS: SECRET } });
  await adapter.sendEmail({ to: "ops@example.com", subject: "Hi", text: "Body" });
  assert.equal(sessions[0].authUsername, "user@example.com");
  assert.equal(sessions[0].authPassword, SECRET);
});

test("smtp refuses recipients outside the domain allowlist before connecting", async (t) => {
  const { sessions, port } = await startSmtpServer(t);
  const adapter = createSmtpAdapter(smtpConfig(port), { env: {} });
  await assert.rejects(
    () => adapter.sendEmail({ to: "ops@outside.example", subject: "Hi", text: "Body" }),
    (err) => err.code === "DELIVERY_NOT_ALLOWLISTED");
  await assert.rejects(
    () => adapter.sendEmail({
      to: ["ops@example.com", "ops@sub.example.com"], subject: "Hi", text: "Body",
    }),
    (err) => err.code === "DELIVERY_NOT_ALLOWLISTED",
    "subdomains do not inherit the allowlist entry");
  assert.equal(sessions.length, 0, "no connection was opened");
});

test("smtp header injection fails closed and sends nothing", async (t) => {
  const { sessions, port } = await startSmtpServer(t);
  const adapter = createSmtpAdapter(smtpConfig(port), { env: {} });
  const attempts = [
    { to: "ops@example.com\r\nBcc: victim@example.com", subject: "Hi", text: "Body" },
    { to: "Ops <ops@example.com>", subject: "Hi", text: "Body" },
    { to: "ops@example.com", subject: "Hi\r\nBcc: victim@example.com", text: "Body" },
    { to: "ops@example.com", subject: "Hi", text: "Body", replyTo: "x@example.com\nBcc: y@example.com" },
    { to: "ops@example.com", subject: "Hi", text: "Body", headers: { "X-Note": "a\r\nBcc: y@example.com" } },
    { to: "ops@example.com", subject: "Hi", text: "Body", headers: { Bcc: "y@example.com" } },
    { to: "ops@example.com", subject: "Hi", text: "Body", from: "spoof@example.com" },
  ];
  for (const attempt of attempts) {
    await assert.rejects(() => adapter.sendEmail(attempt),
      (err) => err.code === "DELIVERY_INVALID_MESSAGE" ||
        err.code === "DELIVERY_NOT_ALLOWLISTED",
      JSON.stringify(attempt));
  }
  assert.equal(sessions.length, 0, "no connection was opened for any injection attempt");
});

test("smtp with STARTTLS required refuses a server that does not advertise it", async (t) => {
  const { sessions, port } = await startSmtpServer(t, { advertiseStarttls: false });
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      secure: "starttls", allowInsecurePlaintext: false,
      auth: { usernameEnvVar: "SMTP_USER", passwordEnvVar: "SMTP_PASS" },
    }),
    { env: { SMTP_USER: "user@example.com", SMTP_PASS: SECRET } });
  await assert.rejects(
    () => adapter.sendEmail({ to: "ops@example.com", subject: "Hi", text: "Body" }),
    (err) => err.code === "DELIVERY_TLS" && !err.message.includes(SECRET));
  const lines = sessions[0].lines.join("\n");
  assert.ok(!lines.includes("AUTH"), "credentials never sent in plaintext");
  assert.ok(!lines.includes("MAIL FROM"), "message never sent in plaintext");
});

// Mint a throwaway self-signed certificate for 127.0.0.1 in a temp dir.
// Returns null when openssl is unavailable, so TLS tests can skip.
function mintLoopbackCert(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-smtp-tls-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  try {
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", keyPath, "-out", certPath, "-days", "1",
      "-subj", "/CN=127.0.0.1",
      "-addext", "subjectAltName=IP:127.0.0.1",
    ], { stdio: "ignore" });
  } catch {
    return null;
  }
  return {
    key: readFileSync(keyPath, "utf8"),
    cert: readFileSync(certPath, "utf8"),
  };
}

test("smtp STARTTLS upgrades, then authenticates and delivers", async (t) => {
  const minted = mintLoopbackCert(t);
  if (!minted) {
    t.skip("openssl is not available to mint a throwaway test certificate");
    return;
  }
  const { key, cert } = minted;
  const { sessions, port } = await startSmtpServer(t, {
    advertiseStarttls: true,
    tlsOptions: { key, cert },
  });
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      secure: "starttls",
      allowInsecurePlaintext: false,
      auth: { usernameEnvVar: "SMTP_USER", passwordEnvVar: "SMTP_PASS" },
      tls: { caEnvVar: "SMTP_CA" },
    }),
    { env: { SMTP_USER: "user@example.com", SMTP_PASS: SECRET, SMTP_CA: cert } });
  const result = await adapter.sendEmail({
    to: "ops@example.com", subject: "Over TLS", text: "Encrypted body.",
  });
  assert.equal(result.delivered, true);
  assert.equal(sessions[0].encrypted, true, "session really upgraded to TLS");
  assert.equal(sessions[0].authPassword, SECRET);
  assert.ok(sessions[0].data.includes("Subject: Over TLS"));
});

test("smtp auth failure reports the code without the credential", async (t) => {
  const { port } = await startSmtpServer(t, { rejectAuth: true });
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      auth: { usernameEnvVar: "SMTP_USER", passwordEnvVar: "SMTP_PASS" },
    }),
    { env: { SMTP_USER: "user@example.com", SMTP_PASS: SECRET } });
  await assert.rejects(
    () => adapter.sendEmail({ to: "ops@example.com", subject: "Hi", text: "Body" }),
    (err) => err.code === "DELIVERY_REJECTED" &&
      err.message.includes("535") && !err.message.includes(SECRET));
});

test("smtp enforces the message size limit before connecting", async (t) => {
  const { sessions, port } = await startSmtpServer(t);
  const adapter = createSmtpAdapter(
    smtpConfig(port, { maxMessageBytes: 300 }), { env: {} });
  await assert.rejects(
    () => adapter.sendEmail({
      to: "ops@example.com", subject: "Hi", text: "x".repeat(1000),
    }),
    (err) => err.code === "DELIVERY_MESSAGE_TOO_LARGE");
  assert.equal(sessions.length, 0);
});

test("smtp implicit TLS delivers without a plaintext greeting", async (t) => {
  const minted = mintLoopbackCert(t);
  if (!minted) {
    t.skip("openssl is not available to mint a throwaway test certificate");
    return;
  }
  const { sessions, port } = await startSmtpServer(t, {
    implicitTls: true,
    tlsOptions: minted,
  });
  const adapter = createSmtpAdapter(
    smtpConfig(port, {
      secure: "implicit",
      allowInsecurePlaintext: false,
      tls: { caEnvVar: "SMTP_CA" },
    }),
    { env: { SMTP_CA: minted.cert } });
  const result = await adapter.sendEmail({
    to: "ops@example.com", subject: "Implicit TLS", text: "Encrypted from byte one.",
  });
  assert.equal(result.delivered, true);
  assert.equal(sessions[0].encrypted, true);
  assert.ok(sessions[0].data.includes("Subject: Implicit TLS"));
});

test("webhook custom header auth reads the credential from env only", async (t) => {
  const { requests, port } = await startHttpServer(t, (record, res) => res.end("ok"));
  const adapter = createWebhookAdapter(
    webhookConfig(port, {
      auth: { type: "header", headerName: "x-api-key", envVar: "HOOK_KEY" },
    }),
    { env: { HOOK_KEY: SECRET } });
  await adapter.send({ ok: true });
  assert.equal(requests[0].headers["x-api-key"], SECRET);
  assert.equal(requests[0].headers.authorization, undefined);
});
