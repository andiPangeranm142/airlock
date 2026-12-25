#!/usr/bin/env node
// Operator-owned local delivery sinks for Airlock proof runs.
//
// Runs an HTTPS webhook sink and an SMTP STARTTLS sink in this separate
// process, bound to 127.0.0.1 only. Every accepted delivery is appended as
// one JSON line to the output file named by --out. The TLS key and cert are
// operator supplied files; this script never generates or stores secrets.
//
// Usage:
//   node examples/operator-sinks.mjs --key key.pem --cert cert.pem --out deliveries.jsonl
// It prints one JSON line with the bound ports, then serves until killed.

import { appendFileSync, readFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

const args = process.argv.slice(2);
function option(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}
const keyPath = option("--key");
const certPath = option("--cert");
const outPath = option("--out");
if (!keyPath || !certPath || !outPath) {
  console.error("Usage: node examples/operator-sinks.mjs --key key.pem --cert cert.pem --out deliveries.jsonl");
  process.exit(2);
}
const tlsOptions = { key: readFileSync(keyPath), cert: readFileSync(certPath) };
function record(entry) {
  appendFileSync(outPath, `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`, "utf8");
}

const webhook = https.createServer(tlsOptions, (req, res) => {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    record({
      sink: "https-webhook", method: req.method, path: req.url,
      body: Buffer.concat(chunks).toString("utf8"),
      idempotencyKey: req.headers["idempotency-key"] || null,
    });
    res.writeHead(202, { "content-type": "application/json" });
    res.end(JSON.stringify({ accepted: true }));
  });
});

const smtp = net.createServer((socket) => {
  let buffer = "";
  let inData = false;
  let data = "";
  let current = socket;
  const send = (line) => current.write(`${line}\r\n`);
  function onData(chunk) {
    buffer += chunk;
    let index;
    while ((index = buffer.indexOf("\r\n")) !== -1) {
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      if (inData) {
        if (line === ".") {
          inData = false;
          record({ sink: "smtp-starttls", data });
          data = "";
          send("250 queued");
        } else data += `${line}\r\n`;
        continue;
      }
      const verb = line.split(" ")[0].toUpperCase();
      if (verb === "EHLO" || verb === "HELO") {
        if (current === socket) send("250-localhost greets\r\n250 STARTTLS");
        else send("250 localhost greets");
      } else if (verb === "STARTTLS") {
        send("220 ready to start TLS");
        const secure = new tls.TLSSocket(socket, { isServer: true, ...tlsOptions });
        socket.removeListener("data", onData);
        secure.setEncoding("utf8");
        secure.on("data", onData);
        secure.on("error", () => {});
        current = secure;
      } else if (verb === "MAIL" || verb === "RCPT" || verb === "RSET") send("250 ok");
      else if (verb === "DATA") { inData = true; send("354 end with a dot on its own line"); }
      else if (verb === "QUIT") { send("221 bye"); current.end(); }
      else send("502 not implemented");
    }
  }
  socket.setEncoding("utf8");
  socket.on("data", onData);
  socket.on("error", () => {});
  send("220 localhost ESMTP ready");
});

await Promise.all([
  new Promise((resolve) => webhook.listen(0, "127.0.0.1", resolve)),
  new Promise((resolve) => smtp.listen(0, "127.0.0.1", resolve)),
]);
console.log(JSON.stringify({
  webhookPort: webhook.address().port,
  smtpPort: smtp.address().port,
  host: "127.0.0.1",
}));
