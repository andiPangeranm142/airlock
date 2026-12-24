import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifyFile, concatLabeled, createLabelTracker, declassify,
  filterLabeled, isLabeledValue, joinLabeled, labelColumns, labelRow,
  labelRows, labelValue, labeledTemplate, LabelManifestError, mapLabeled,
  matchGlob, mergeLabeled, normalizeLabels, parseLabeled, pickLabeled,
  scanForSecrets, stringifyLabeled, unionLabels, unwrap,
  validateLabelManifest,
} from "../src/label-sources.js";
import {
  labelFileContents, loadLabelManifestFile, parseLabelManifestJson,
} from "../runtime/label-sources.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// Fake credential fixtures, assembled so no real-looking secret sits in
// the repo as one literal.
const FAKE = {
  aws: "AKIA" + "1234567890ABCDEF",
  github: "ghp_" + "a1B2".repeat(9),
  githubPat: "github_pat_" + "x9".repeat(30),
  jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123",
  bearer: "Bearer " + "tok_" + "z".repeat(24),
  privateKey: "-----BEGIN " + "RSA PRIVATE KEY-----",
};

function manifest(overrides = {}) {
  return validateLabelManifest({
    version: 1,
    defaultLabel: "internal",
    files: [
      { pattern: "secrets/**", labels: ["secret"] },
      { pattern: "*.pem", labels: ["secret"] },
      { pattern: "customers/**", labels: ["pii"] },
      { pattern: "docs/public/**", labels: ["public"] },
    ],
    database: {
      tables: {
        customers: {
          defaultLabel: "internal",
          columns: {
            id: ["public"],
            email: ["pii"],
            password_hash: ["secret"],
          },
        },
      },
    },
    ...overrides,
  });
}

// --- Secret scanner: true positives -------------------------------------

test("scanner flags each credential pattern without echoing the value", () => {
  const cases = [
    [FAKE.privateKey, "private-key-header"],
    [`aws key ${FAKE.aws} here`, "aws-access-key-id"],
    [`token ${FAKE.github}`, "github-token"],
    [`token ${FAKE.githubPat}`, "github-token"],
    [`Authorization: ${FAKE.bearer}`, "bearer-token"],
    [`session ${FAKE.jwt}`, "jwt"],
    [`api_key = "live-value-987654321"`, "generic-secret-assignment"],
    [`"client_secret": "shhh-value-123456"`, "generic-secret-assignment"],
    ["DATABASE_PASSWORD=hunter2hunter2", "generic-secret-assignment"],
    ["AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "generic-secret-assignment"],
    ["Authorization: Basic dXNlcjpwYXNzd29yZA==", "basic-auth"],
  ];
  for (const [text, patternId] of cases) {
    const result = scanForSecrets(text);
    assert.deepEqual(result.labels, ["secret"], text);
    assert.equal(result.findings.length, 1, text);
    assert.equal(result.findings[0].patternId, patternId, text);
    assert.equal(result.findings[0].label, "secret");
    // The finding must be loggable: no part of the secret value in it.
    const serialized = JSON.stringify(result);
    for (const secret of Object.values(FAKE)) {
      assert.ok(!serialized.includes(secret), `finding leaked ${patternId}`);
    }
    assert.ok(!serialized.includes("live-value-987654321"));
    assert.ok(!serialized.includes("hunter2hunter2"));
  }
});

test("scanner reports line and column, sorted by position", () => {
  const text = `first line\nkey is ${FAKE.aws}\nand ${FAKE.github}`;
  const result = scanForSecrets(text);
  assert.equal(result.findings.length, 2);
  assert.equal(result.findings[0].patternId, "aws-access-key-id");
  assert.equal(result.findings[0].line, 2);
  assert.equal(result.findings[0].column, 8);
  assert.equal(result.findings[1].patternId, "github-token");
  assert.equal(result.findings[1].line, 3);
});

test("overlapping matches collapse to the most specific pattern", () => {
  const assigned = scanForSecrets(`api_key = "${FAKE.github}"`);
  assert.equal(assigned.findings.length, 1);
  assert.equal(assigned.findings[0].patternId, "github-token");
  const bearerJwt = scanForSecrets(`Authorization: Bearer ${FAKE.jwt}`);
  assert.equal(bearerJwt.findings.length, 1);
  assert.equal(bearerJwt.findings[0].patternId, "bearer-token");
});

test("scanner is deterministic and caps findings with a truncated flag", () => {
  const text = Array.from({ length: 5 }, () => FAKE.aws).join(" ");
  assert.deepEqual(scanForSecrets(text), scanForSecrets(text));
  const capped = scanForSecrets(text, { maxFindings: 2 });
  assert.equal(capped.findings.length, 2);
  assert.equal(capped.truncated, true);
  assert.throws(() => scanForSecrets(42), TypeError);
});

// --- Secret scanner: honest false positives and negatives ---------------

test("public identifiers and lookalikes are not flagged", () => {
  const clean = [
    "order 550e8400-e29b-41d4-a716-446655440000 shipped",
    "commit 93dbf90e1a2b3c4d5e6f708192a3b4c5d6e7f809",
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN CERTIFICATE-----",
    "AKIA123 is too short to be an AWS key",
    "ghp_short is not a GitHub token",
    "the bearer of this news",
    "version 1.20.300 of the package",
    "eyJhbGciOiJIUzI1NiJ9 is only a JWT header",
    'api_key = "your-api-key-here"',
    'api_key = "example-key-123456"',
    "password = process.env.DB_PASSWORD",
    'secret = "${VAULT_SECRET}"',
    "the password field is required",
  ];
  for (const text of clean) {
    const result = scanForSecrets(text);
    assert.deepEqual(result.findings, [], text);
    // Empty labels mean no known pattern matched, not proven public.
    assert.deepEqual(result.labels, [], text);
  }
});

test("known false positives: documentation keys and public JWTs flag", () => {
  // A structured token in docs is flagged even when it is an example.
  const docsKey = "AKIA" + "IOSFODNN7EXAMPLE";
  assert.equal(scanForSecrets(`example: ${docsKey}`).findings.length, 1);
  // A JWT used as a public identifier still flags, at medium confidence.
  const jwt = scanForSecrets(FAKE.jwt);
  assert.equal(jwt.findings[0].confidence, "medium");
  // Prose that assigns a long value to a sensitive name flags too.
  const prose = scanForSecrets("password: correcthorsebatterystaple");
  assert.equal(prose.findings[0].patternId, "generic-secret-assignment");
});

test("known false negatives: split and encoded secrets pass unseen", () => {
  const split = `ghp_${"a1B2".repeat(4)}` + " " + "c3D4".repeat(5);
  assert.deepEqual(scanForSecrets(split).findings, []);
  const encoded = Buffer.from(FAKE.github).toString("base64");
  assert.deepEqual(scanForSecrets(encoded).findings, []);
  const reversed = [...FAKE.aws].reverse().join("");
  assert.deepEqual(scanForSecrets(reversed).findings, []);
});

// --- Manifest validation: fail closed -----------------------------------

test("the shipped example manifest validates and classifies as documented", () => {
  const loaded = loadLabelManifestFile(path.join(root, "examples", "label-manifest.json"));
  assert.deepEqual(loaded.warnings, []);
  assert.deepEqual(classifyFile("secrets/prod/token.txt", loaded).labels, ["secret"]);
  assert.deepEqual(classifyFile("deploy/cert.pem", loaded).labels, ["secret"]);
  assert.deepEqual(classifyFile(".env.local", loaded).labels, ["secret"]);
  assert.deepEqual(classifyFile("customers/export.csv", loaded).labels, ["pii"]);
  assert.deepEqual(classifyFile("docs/public/intro.md", loaded).labels, ["public"]);
  assert.deepEqual(classifyFile("src/app.js", loaded).labels, ["internal"]);
  assert.deepEqual(
    labelRow("customers", { id: 1, email: "a@example.com" }, loaded).labels,
    ["pii"]);
});

test("manifest validation rejects unknown fields, bad labels, bad versions", () => {
  const bad = [
    [{ version: 1, filez: [] }, /unknown field "filez"/],
    [{ version: 2 }, /"version" must be 1/],
    [{}, /"version" must be 1/],
    [{ version: 1, defaultLabel: "topsecret" }, /defaultLabel must be one of/],
    [{ version: 1, files: [{ pattern: "x/**", labels: ["classified"] }] },
      /unknown label "classified"/],
    [{ version: 1, files: [{ pattern: "x/**", labels: [] }] },
      /labels must be a non-empty array/],
    [{ version: 1, files: [{ pattern: "x/**", labels: ["secret"], owner: "ops" }] },
      /unknown field "owner"/],
    [{ version: 1, files: "secrets/**" }, /"files" must be an array/],
    [{ version: 1, database: { tables: { t: { columns: { c: ["nope"] } } } } },
      /unknown label "nope"/],
    [{ version: 1, database: { tablez: {} } }, /unknown field "tablez"/],
    ["not an object", /must be a JSON object/],
  ];
  for (const [input, pattern] of bad) {
    assert.throws(
      () => validateLabelManifest(input),
      (err) => err instanceof LabelManifestError && pattern.test(err.message),
      JSON.stringify(input));
  }
});

test("manifest validation rejects malformed and duplicate globs", () => {
  const badPatterns = ["", "../secrets/**", "secrets/../x", "a**b/c", "secrets\\**",
    "secrets//x", "[abc/x", "/"];
  for (const pattern of badPatterns) {
    assert.throws(
      () => validateLabelManifest({
        version: 1, files: [{ pattern, labels: ["secret"] }],
      }),
      LabelManifestError, pattern);
  }
  assert.throws(
    () => validateLabelManifest({
      version: 1,
      files: [
        { pattern: "secrets/**", labels: ["secret"] },
        { pattern: "secrets/**", labels: ["public"] },
      ],
    }),
    /repeats pattern/);
});

test("a public default label is legal but warned about", () => {
  const loaded = validateLabelManifest({ version: 1, defaultLabel: "public" });
  assert.equal(loaded.warnings.length, 1);
  assert.match(loaded.warnings[0], /unmatched file will be labeled public/);
  const silent = validateLabelManifest({ version: 1 });
  assert.equal(silent.defaultLabel, "internal");
  assert.deepEqual(silent.warnings, []);
});

test("manifest file loading fails closed on missing and invalid files", (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-labels-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.throws(
    () => loadLabelManifestFile(path.join(dir, "missing.json")),
    /Cannot read label manifest/);
  const broken = path.join(dir, "broken.json");
  writeFileSync(broken, "{not json", "utf8");
  assert.throws(() => loadLabelManifestFile(broken), /not valid JSON/);
  assert.throws(() => parseLabelManifestJson('{"version": 9}'), /"version" must be 1/);
});

// --- Glob matching and file classification ------------------------------

test("glob semantics: basename, anchor, globstar, classes, directories", () => {
  const cases = [
    ["*.pem", "a/b/cert.pem", true],
    ["*.pem", "a/b/cert.pem.txt", false],
    ["secrets/**", "secrets/prod/key.txt", true],
    ["secrets/**", "other/secrets/key.txt", false],
    ["**/secrets/**", "other/secrets/key.txt", true],
    ["**/secrets/**", "secrets/key.txt", true],
    ["a/**/b.txt", "a/b.txt", true],
    ["a/**/b.txt", "a/x/y/b.txt", true],
    ["a/**/b.txt", "a/x/y/c.txt", false],
    ["/README.md", "README.md", true],
    ["/README.md", "docs/README.md", false],
    ["src/*.js", "src/app.js", true],
    ["src/*.js", "src/deep/app.js", false],
    ["file?.txt", "file1.txt", true],
    ["file?.txt", "file12.txt", false],
    ["[abc].txt", "b.txt", true],
    ["[!abc].txt", "b.txt", false],
    ["build/", "build/out.js", true],
    ["build/", "src/build/out.js", true],
    ["**", "any/thing.txt", true],
    ["Secrets/**", "secrets/key.txt", false],
  ];
  for (const [pattern, filePath, expected] of cases) {
    assert.equal(matchGlob(pattern, filePath), expected, `${pattern} vs ${filePath}`);
  }
});

test("classification unions matching rules and defaults fail-closed", () => {
  const loaded = validateLabelManifest({
    version: 1,
    files: [
      { pattern: "docs/**", labels: ["internal"] },
      { pattern: "docs/public/**", labels: ["public"] },
      { pattern: "**/*.pem", labels: ["secret"] },
    ],
  });
  // A narrower public rule cannot carve away a broader internal rule.
  const carved = classifyFile("docs/public/intro.md", loaded);
  assert.deepEqual(carved.labels, ["internal"]);
  assert.deepEqual(carved.matchedPatterns, ["docs/**", "docs/public/**"]);
  assert.equal(carved.source, "manifest");
  const unmatched = classifyFile("src/app.js", loaded);
  assert.deepEqual(unmatched.labels, ["internal"]);
  assert.equal(unmatched.source, "default");
});

test("classification refuses absolute and escaping paths", () => {
  const loaded = manifest();
  for (const badPath of ["/etc/passwd", "../secret.txt", "a/../../b", "", "C:\\keys\\a.pem"]) {
    assert.throws(() => classifyFile(badPath, loaded), LabelManifestError, badPath);
  }
  // Windows separators inside a relative path normalize instead.
  assert.deepEqual(classifyFile("secrets\\prod\\key.txt", loaded).labels, ["secret"]);
});

test("labelFileContents unions manifest and scanner, neither lowers", () => {
  const loaded = manifest();
  const secretInPublic = labelFileContents(
    "docs/public/intro.md", `leaked ${FAKE.github}`, loaded);
  assert.deepEqual(secretInPublic.labels, ["secret"]);
  const cleanInSecret = labelFileContents("secrets/notes.txt", "nothing here", loaded);
  assert.deepEqual(cleanInSecret.labels, ["secret"]);
  assert.deepEqual(cleanInSecret.scan.findings, []);
});

// --- Database column tags ------------------------------------------------

test("row labeling unions column tags and surfaces unknown columns", () => {
  const loaded = manifest();
  const row = labelRow("customers", { id: 7, email: "a@example.com", nickname: "x" }, loaded);
  assert.deepEqual(row.labels, ["internal", "pii"]);
  assert.deepEqual(row.unknownColumns, ["nickname"]);
  assert.deepEqual(row.columns.id, { labels: ["public"], source: "manifest" });
  assert.deepEqual(row.columns.nickname, { labels: ["internal"], source: "default" });
  const secretRow = labelRow("customers", { id: 7, password_hash: "x" }, loaded);
  assert.deepEqual(secretRow.labels, ["secret"]);
});

test("column labeling works before a query runs; unknown tables throw", () => {
  const loaded = manifest();
  assert.deepEqual(labelColumns("customers", ["id"], loaded).labels, ["public"]);
  assert.throws(() => labelColumns("orders", ["id"], loaded), /not in the label manifest/);
  assert.throws(() => labelRow("customers", [1, 2], loaded), TypeError);
  const many = labelRows("customers", [{ id: 1 }, { email: "a@example.com" }], loaded);
  assert.deepEqual(many.labels, ["pii"]);
  assert.deepEqual(labelRows("customers", [], loaded).labels, ["internal"]);
});

// --- Provenance tracker --------------------------------------------------

test("labelValue requires labels and a source; values stay frozen", () => {
  const labeled = labelValue("hello", ["internal"], "tickets.read");
  assert.ok(isLabeledValue(labeled));
  assert.equal(unwrap(labeled), "hello");
  assert.throws(() => labelValue("x", ["internal"], ""), /non-empty source/);
  assert.throws(() => labelValue("x", ["classified"], "src"), /unknown label/);
  assert.throws(() => labelValue("x", [], "src"), /non-empty array/);
  // Public mixed with stronger labels normalizes away.
  assert.deepEqual(labelValue("x", ["public", "pii"], "src").labels, ["pii"]);
  assert.deepEqual(normalizeLabels(["secret", "internal", "secret"]),
    ["internal", "secret"]);
  assert.deepEqual(unionLabels(["public"], ["pii"]), ["pii"]);
});

test("concat and template carry labels through string building", () => {
  const name = labelValue("Ada", ["pii"], "db:customers.email");
  const greeting = concatLabeled("Dear ", name, ", welcome.");
  assert.equal(greeting.value, "Dear Ada, welcome.");
  assert.deepEqual(greeting.labels, ["pii"]);
  assert.ok(greeting.provenance.some((entry) => entry.source === "db:customers.email"));
  assert.ok(greeting.provenance.some((entry) => entry.source === "concat"));

  const code = labelValue("123456", ["secret"], "vault");
  const message = labeledTemplate`Your code is ${code}.`;
  assert.equal(message.value, "Your code is 123456.");
  assert.deepEqual(message.labels, ["secret"]);
  assert.throws(() => labeledTemplate("not a tag"), TypeError);
  assert.deepEqual(concatLabeled("plain ", "literal").labels, ["public"]);
});

test("join, map, and filter keep taint, including selection channels", () => {
  const rows = [
    labelValue("ada@example.com", ["pii"], "db:customers"),
    labelValue("grace@example.com", ["pii"], "db:customers"),
  ];
  const joined = joinLabeled(rows, ", ");
  assert.equal(joined.value, "ada@example.com, grace@example.com");
  assert.deepEqual(joined.labels, ["pii"]);

  const upper = mapLabeled(rows, (value) => value.toUpperCase());
  assert.deepEqual(upper.value, ["ADA@EXAMPLE.COM", "GRACE@EXAMPLE.COM"]);
  assert.deepEqual(upper.labels, ["pii"]);

  const enriched = mapLabeled(["public-note"], () =>
    labelValue("derived", ["internal"], "summarize"));
  assert.deepEqual(enriched.labels, ["internal"]);

  // Filtering everything out still carries the label: the empty result
  // reveals that no element matched the predicate.
  const none = filterLabeled(rows, () => false);
  assert.deepEqual(none.value, []);
  assert.deepEqual(none.labels, ["pii"]);

  // A labeled predicate result taints an otherwise public list.
  const secretFlag = labelValue(true, ["secret"], "vault");
  const selected = filterLabeled(["a", "b"], () => secretFlag);
  assert.deepEqual(selected.labels, ["secret"]);
});

test("pick uses per-field labels; merge unions and tracks fields", () => {
  const tracker = createLabelTracker();
  const row = tracker.fromRow(
    "customers", { id: 7, email: "ada@example.com" }, manifest());
  assert.deepEqual(row.labels, ["pii"]);
  const pickedId = pickLabeled(row, ["id"]);
  assert.deepEqual(pickedId.value, { id: 7 });
  assert.deepEqual(pickedId.labels, ["public"]);
  assert.deepEqual(pickLabeled(row, ["email"]).labels, ["pii"]);
  assert.throws(() => pickLabeled(row, ["missing"]), /not present/);

  // Without per-field labels, pick inherits the whole label.
  const opaque = labelValue({ id: 7, email: "a@example.com" }, ["pii"], "email.read");
  assert.deepEqual(pickLabeled(opaque, ["id"]).labels, ["pii"]);

  const merged = mergeLabeled(
    labelValue({ a: 1 }, ["internal"], "notes"),
    labelValue({ b: 2 }, ["pii"], "db:customers"));
  assert.deepEqual(merged.value, { a: 1, b: 2 });
  assert.deepEqual(merged.labels, ["internal", "pii"]);
  assert.deepEqual(pickLabeled(merged, ["a"]).labels, ["internal"]);
});

test("JSON round trip keeps labels; plain stringify fails closed", () => {
  const payload = labelValue(
    { email: "ada@example.com", nested: labelValue("tok", ["secret"], "vault") },
    ["pii"], "db:customers");
  const encoded = stringifyLabeled(payload);
  assert.equal(typeof encoded.value, "string");
  assert.deepEqual(encoded.labels, ["pii", "secret"]);
  const decoded = parseLabeled(encoded);
  assert.deepEqual(decoded.value, { email: "ada@example.com", nested: "tok" });
  assert.deepEqual(decoded.labels, ["pii", "secret"]);
  assert.throws(() => JSON.stringify(payload), /drop its labels/);
  assert.throws(() => parseLabeled(labelValue("not json", ["internal"], "x")),
    /invalid JSON/);
  assert.throws(() => parseLabeled("plain string"), TypeError);
});

test("declassify demands reason, approver, audit sink, and a real downgrade", () => {
  const secret = labelValue("redacted summary", ["secret"], "vault");
  const events = [];
  const lowered = declassify(secret, {
    labels: ["internal"],
    reason: "Summary reviewed, no credential material remains.",
    approver: "ops-lead",
    onAudit: (event) => events.push(event),
    now: () => new Date("2026-12-25T00:00:00Z"),
  });
  assert.deepEqual(lowered.labels, ["internal"]);
  assert.equal(events.length, 1);
  assert.equal(events[0].type, "declassify");
  assert.equal(events[0].approver, "ops-lead");
  assert.deepEqual([...events[0].fromLabels], ["secret"]);
  assert.deepEqual([...events[0].toLabels], ["internal"]);
  assert.equal(events[0].at, "2026-12-25T00:00:00.000Z");
  assert.ok(lowered.provenance.some((entry) => entry.kind === "declassify"));

  const base = { labels: ["internal"], reason: "reviewed and safe", approver: "ops" };
  assert.throws(() => declassify(secret, { ...base }), /onAudit/);
  assert.throws(
    () => declassify(secret, { ...base, reason: "ok", onAudit: () => {} }), /reason/);
  assert.throws(
    () => declassify(secret, { ...base, approver: " ", onAudit: () => {} }), /approver/);
  assert.throws(
    () => declassify(secret, { ...base, labels: ["secret"], onAudit: () => {} }),
    /strictly weaken/);
  assert.throws(
    () => declassify(secret, {
      ...base,
      onAudit: () => { throw new Error("audit sink down"); },
    }),
    /audit sink down/);
});

test("tracker binds sources together and records audit events", () => {
  const seen = [];
  const tracker = createLabelTracker({ onAudit: (event) => seen.push(event) });
  const loaded = manifest();

  const scanned = tracker.fromScan(`key ${FAKE.aws}`, "files.read:config.txt");
  assert.deepEqual(scanned.labels, ["secret"]);
  assert.match(scanned.provenance[0].detail, /aws-access-key-id/);
  // A clean scan is internal, not public, until an operator vouches.
  assert.deepEqual(tracker.fromScan("hello world", "web.fetch").labels, ["internal"]);
  assert.deepEqual(
    tracker.fromScan("hello world", "web.fetch", { cleanLabel: "public" }).labels,
    ["public"]);

  const fromFile = tracker.fromFile("docs/public/intro.md", `leak ${FAKE.github}`, loaded);
  assert.deepEqual(fromFile.labels, ["secret"]);

  const lowered = tracker.declassify(scanned, {
    labels: ["internal"],
    reason: "Key rotated and revoked after review.",
    approver: "security",
  });
  assert.deepEqual(lowered.labels, ["internal"]);
  assert.equal(tracker.auditEvents.length, 1);
  assert.equal(seen.length, 1);
  assert.equal(seen[0], tracker.auditEvents[0]);
});

test("tracker limits are honest: unwrapped values lose their taint", () => {
  const secret = labelValue("s3cr3t-value", ["secret"], "vault");
  // Once code unwraps to a plain string and mixes it back in as a
  // literal, no tracker can tell. This test pins that limit so the
  // documentation cannot overclaim.
  const laundered = concatLabeled("value: ", unwrap(secret));
  assert.deepEqual(laundered.labels, ["public"]);
});
