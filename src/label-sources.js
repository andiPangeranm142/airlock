// Trusted label sources: where payload labels come from, and how they
// travel with a value.
//
// The policy engine judges a tool call by its payloadLabels. Those labels
// are only as trustworthy as their source, so this module provides three
// deterministic sources plus a provenance tracker:
//
// 1. scanForSecrets: pattern scan for common credential shapes. Findings
//    name the pattern and its position, never the matched value, so a
//    finding can be logged or shown without leaking the secret it found.
//    No finding means "no known pattern matched". It is not proof that a
//    text is public: split, encoded, or novel-format secrets pass unseen.
// 2. A classification manifest: file path globs and database column tags
//    declared by the operator. Validation is fail-closed: unknown fields,
//    bad labels, and malformed patterns raise LabelManifestError instead
//    of being ignored, because a typo in a classification file must stop
//    the run, not quietly downgrade data.
// 3. LabeledValue plus operations (concat, template, join, map, filter,
//    pick, merge, stringify, parse) that carry labels and provenance
//    through transformations, so a secret stays labeled secret after it
//    is reshaped. The only way down is declassify, which requires a
//    reason, an approver, and an audit callback that receives the event
//    before the downgraded value is handed back.
//
// Pure module: no DOM, no network, no Node APIs. Imported by the web app,
// the runtime, the CLI, and node tests alike.

import { LABELS } from "./policy.js";

export { LABELS };

const LABEL_RANK = { public: 0, internal: 1, pii: 2, secret: 3 };

export class LabelManifestError extends Error {
  constructor(message) {
    super(message);
    this.name = "LabelManifestError";
  }
}

function manifestFail(source, detail) {
  throw new LabelManifestError(`Invalid label manifest ${source}: ${detail}`);
}

function typeName(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Canonical label set: validated, deduplicated, in LABELS order. "public"
// is dropped when any stronger label is present, because a payload that is
// part secret is not public in any sense the policy engine should act on.
export function normalizeLabels(labels, what = "labels") {
  if (!Array.isArray(labels) || labels.length === 0) {
    throw new TypeError(`${what} must be a non-empty array drawn from ${LABELS.join(", ")}.`);
  }
  for (const label of labels) {
    if (!LABELS.includes(label)) {
      throw new TypeError(
        `${what} contains unknown label ${JSON.stringify(label)}. Known labels: ${LABELS.join(", ")}.`);
    }
  }
  const set = new Set(labels);
  if (set.size > 1) set.delete("public");
  return LABELS.filter((label) => set.has(label));
}

export function unionLabels(...labelLists) {
  const all = labelLists.flatMap((list) => (list ? [...list] : []));
  if (all.length === 0) return ["public"];
  return normalizeLabels(all, "unionLabels input");
}

export function maxLabelRank(labels) {
  return Math.max(...normalizeLabels(labels).map((label) => LABEL_RANK[label]));
}

// ---------------------------------------------------------------------------
// 1. Deterministic secret scanner
// ---------------------------------------------------------------------------

export const SECRET_PATTERN_IDS = [
  "private-key-header",
  "aws-access-key-id",
  "github-token",
  "basic-auth",
  "bearer-token",
  "jwt",
  "generic-secret-assignment",
];

// Values that look like assignments but are placeholders or references, not
// literal credentials. Only consulted for the generic assignment and bearer
// patterns; a structured token (GitHub, AWS, private key) is flagged even
// when it appears in documentation, which is a known false positive.
const PLACEHOLDER_RE =
  /^(?:example|placeholder|changeme|change-me|your[-_]|x{3,}|\*{3,}|redacted|dummy|sample|todo|none|null|undefined|true|false|process\.env\b|import\.meta\b|env\.)/i;

function isPlaceholderValue(value) {
  if (PLACEHOLDER_RE.test(value)) return true;
  if (/(^|[-_])example([-_]|$)/i.test(value)) return true;
  if (value.includes("${") || value.includes("<") || value.includes(">")) return true;
  if (/^(.)\1+$/.test(value)) return true;
  return false;
}

const SECRET_PATTERNS = [
  {
    id: "private-key-header",
    confidence: "high",
    // BEGIN PUBLIC KEY and BEGIN CERTIFICATE deliberately do not match.
    regex: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: "aws-access-key-id",
    confidence: "high",
    regex: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "github-token",
    confidence: "high",
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
  },
  {
    id: "basic-auth",
    confidence: "high",
    regex: /\bAuthorization\s*:\s*Basic\s+([A-Za-z0-9+/]{12,}={0,2})/gi,
    valueGroup: 1,
  },
  {
    id: "bearer-token",
    confidence: "high",
    regex: /\bBearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})/gi,
    valueGroup: 1,
    skipPlaceholder: true,
  },
  {
    id: "jwt",
    // Medium confidence: a JWT can be a public identifier token. It is
    // flagged because signed bearer JWTs are credentials far more often.
    // The eyJ prefix is the base64url of a JSON header starting with {" .
    confidence: "medium",
    regex: /\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "generic-secret-assignment",
    confidence: "medium",
    // Quoted form: api_key: "...", "password": '...', clientSecret = "..."
    regex:
      /(?:api[_-]?key|apikey|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|access[_-]?key|secret(?:[_-]?(?:key|access[_-]?key))?|password|passwd)\b["']?\s*[:=]\s*(["'])([^"'\s]{8,})\1/gi,
    valueGroup: 2,
    skipPlaceholder: true,
  },
  {
    id: "generic-secret-assignment",
    confidence: "medium",
    // Unquoted form: API_KEY=..., password: ... (env files, shell, prose).
    regex:
      /(?:api[_-]?key|apikey|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|access[_-]?key|secret(?:[_-]?(?:key|access[_-]?key))?|password|passwd)\b\s*[:=]\s*([A-Za-z0-9_\-./+~]{12,}={0,2})/gi,
    valueGroup: 1,
    skipPlaceholder: true,
  },
];

function lineAndColumn(text, index) {
  let line = 1;
  let lineStart = 0;
  for (let i = 0; i < index; i += 1) {
    if (text[i] === "\n") {
      line += 1;
      lineStart = i + 1;
    }
  }
  return { line, column: index - lineStart + 1 };
}

// Scan text for credential patterns. Returns
// { labels, findings, truncated } where labels is ["secret"] when anything
// matched and [] otherwise. Empty labels mean no known pattern matched,
// never that the text was proven public. Findings carry patternId, label,
// confidence, index, length, line, and column. The matched value itself
// is never included, in any field, so findings are safe to log.
export function scanForSecrets(text, { maxFindings = 100 } = {}) {
  if (typeof text !== "string") {
    throw new TypeError(`scanForSecrets expects a string, got ${typeName(text)}.`);
  }
  if (!Number.isInteger(maxFindings) || maxFindings < 1) {
    throw new TypeError("maxFindings must be a positive integer.");
  }
  const candidates = [];
  SECRET_PATTERNS.forEach((pattern, priority) => {
    pattern.regex.lastIndex = 0;
    let match;
    while ((match = pattern.regex.exec(text)) !== null) {
      const value = pattern.valueGroup ? match[pattern.valueGroup] : match[0];
      if (pattern.skipPlaceholder && isPlaceholderValue(value)) continue;
      candidates.push({
        patternId: pattern.id,
        confidence: pattern.confidence,
        index: match.index,
        length: match[0].length,
        priority,
      });
      if (match[0].length === 0) pattern.regex.lastIndex += 1;
    }
  });
  // Overlapping matches (a GitHub token assigned to api_key, a JWT after
  // Bearer) collapse to the most specific pattern, earliest first.
  candidates.sort((a, b) => a.priority - b.priority || a.index - b.index);
  const accepted = [];
  for (const candidate of candidates) {
    const overlaps = accepted.some((other) =>
      candidate.index < other.index + other.length &&
      other.index < candidate.index + candidate.length);
    if (!overlaps) accepted.push(candidate);
  }
  accepted.sort((a, b) => a.index - b.index);
  const truncated = accepted.length > maxFindings;
  const findings = accepted.slice(0, maxFindings).map((candidate) => ({
    patternId: candidate.patternId,
    label: "secret",
    confidence: candidate.confidence,
    index: candidate.index,
    length: candidate.length,
    ...lineAndColumn(text, candidate.index),
  }));
  return {
    labels: findings.length > 0 ? ["secret"] : [],
    findings,
    truncated,
  };
}

// ---------------------------------------------------------------------------
// 2. Classification manifest: file globs and database column tags
// ---------------------------------------------------------------------------
//
// Manifest shape (see examples/label-manifest.json):
// {
//   "version": 1,
//   "defaultLabel": "internal",
//   "files": [
//     { "pattern": "secrets/**", "labels": ["secret"], "reason": "..." },
//     { "pattern": "*.pem", "labels": ["secret"] }
//   ],
//   "database": {
//     "tables": {
//       "customers": {
//         "defaultLabel": "internal",
//         "columns": { "email": ["pii"], "id": ["public"] }
//       }
//     }
//   }
// }
//
// Glob rules, gitignore flavored and deliberately small:
// - "**" as a whole segment matches zero or more path segments.
// - "*" matches within one segment, "?" one character in one segment,
//   "[abc]" and "[!abc]" a character class in one segment.
// - A pattern with no "/" matches the basename at any depth ("*.pem").
// - A pattern with a "/" is anchored at the root; a leading "/" is the
//   same anchor written explicitly. A trailing "/" means the directory
//   and everything under it.
// - Matching is case sensitive. Backslashes, ".." segments, and a "**"
//   glued to other characters are rejected at validation time.
//
// When several file rules match one path their labels are unioned, never
// overridden, so a broad secret rule cannot be carved away by a narrower
// public rule added later by mistake. Unmatched paths get defaultLabel,
// which itself defaults to "internal": silence in the manifest never
// means public unless the operator wrote "public" explicitly.

const MANIFEST_FIELDS = ["version", "defaultLabel", "files", "database"];
const FILE_RULE_FIELDS = ["pattern", "labels", "reason"];
const DATABASE_FIELDS = ["tables"];
const TABLE_FIELDS = ["columns", "defaultLabel"];
const COLUMN_FIELDS = ["labels", "reason"];

function rejectUnknownFields(source, where, object, knownFields) {
  for (const field of Object.keys(object)) {
    if (!knownFields.includes(field)) {
      manifestFail(source,
        `${where} has unknown field "${field}". Known fields: ${knownFields.join(", ")}.`);
    }
  }
}

function validateManifestLabels(source, where, labels) {
  if (!Array.isArray(labels) || labels.length === 0) {
    manifestFail(source,
      `${where} labels must be a non-empty array drawn from ${LABELS.join(", ")}.`);
  }
  for (const label of labels) {
    if (!LABELS.includes(label)) {
      manifestFail(source,
        `${where} has unknown label ${JSON.stringify(label)}. Known labels: ${LABELS.join(", ")}.`);
    }
  }
  return normalizeLabels(labels);
}

function validateDefaultLabel(source, where, value) {
  if (value === undefined) return "internal";
  if (!LABELS.includes(value)) {
    manifestFail(source,
      `${where} defaultLabel must be one of ${LABELS.join(", ")}, got ${JSON.stringify(value)}.`);
  }
  return value;
}

function validateReason(source, where, value) {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !value.trim()) {
    manifestFail(source, `${where} reason must be a non-empty string when present.`);
  }
  return value.trim();
}

export function validateGlobPattern(pattern, source = "pattern") {
  const fail = (detail) => {
    throw new LabelManifestError(`Invalid glob ${source}: ${detail}`);
  };
  if (typeof pattern !== "string" || !pattern.trim()) {
    fail(`pattern must be a non-empty string, got ${JSON.stringify(pattern)}.`);
  }
  const trimmed = pattern.trim();
  if (trimmed.includes("\\")) fail(`"${trimmed}" must use forward slashes, not backslashes.`);
  if (trimmed.includes("\0")) fail("pattern must not contain NUL bytes.");
  const body = trimmed.replace(/^\//, "").replace(/\/$/, "");
  if (!body) fail(`"${trimmed}" does not name anything.`);
  for (const segment of body.split("/")) {
    if (segment === "") fail(`"${trimmed}" contains an empty segment.`);
    if (segment === "." || segment === "..") {
      fail(`"${trimmed}" must not contain "${segment}" segments.`);
    }
    if (segment.includes("**") && segment !== "**") {
      fail(`"${trimmed}" uses "**" inside a segment; "**" must stand alone between slashes.`);
    }
    if (segment.includes("[") && !/\[[^\]]+\]/.test(segment)) {
      fail(`"${trimmed}" contains an unterminated character class.`);
    }
  }
  return trimmed;
}

const globCache = new Map();

function segmentToRegex(segment) {
  let out = "";
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (ch === "*") {
      out += "[^/]*";
    } else if (ch === "?") {
      out += "[^/]";
    } else if (ch === "[") {
      const close = segment.indexOf("]", i);
      let inner = segment.slice(i + 1, close);
      if (inner.startsWith("!")) inner = `^${inner.slice(1)}`;
      out += `[${inner.replace(/\\/g, "\\\\")}]`;
      i = close;
    } else {
      out += ch.replace(/[.+^${}()|]/g, "\\$&");
    }
  }
  return out;
}

function compileGlob(pattern) {
  const cached = globCache.get(pattern);
  if (cached) return cached;
  const anchored = pattern.startsWith("/") || pattern.slice(0, -1).includes("/");
  const directoryOnly = pattern.endsWith("/");
  const body = pattern.replace(/^\//, "").replace(/\/$/, "");
  const segments = body.split("/");
  let regexBody = "";
  let needSlash = false;
  segments.forEach((segment, index) => {
    const last = index === segments.length - 1;
    if (segment === "**") {
      if (index === 0 && last) {
        regexBody += ".*";
        needSlash = false;
      } else if (index === 0) {
        // Leading "**/": zero or more whole segments, slash included.
        regexBody += "(?:[^/]+/)*";
        needSlash = false;
      } else if (last) {
        // Trailing "/**": the directory itself and everything under it.
        regexBody += "(?:/.*)?";
        needSlash = false;
      } else {
        // Middle "/**/": zero or more whole segments between the slashes.
        regexBody += "(?:/[^/]+)*";
        needSlash = true;
      }
    } else {
      if (needSlash) regexBody += "/";
      regexBody += segmentToRegex(segment);
      needSlash = true;
    }
  });
  if (directoryOnly) regexBody += "(?:/.*)?";
  const prefix = anchored ? "^" : "^(?:.*/)?";
  const regex = new RegExp(`${prefix}${regexBody}$`);
  globCache.set(pattern, regex);
  return regex;
}

// Normalize a caller supplied path for classification. Absolute paths and
// parent traversal throw: classification must never bless a path that
// escapes the tree the manifest describes.
export function normalizeClassifiedPath(path) {
  if (typeof path !== "string" || !path.trim()) {
    throw new LabelManifestError(
      `Path to classify must be a non-empty relative path string, got ${JSON.stringify(path)}.`);
  }
  const slashed = path.trim().replace(/\\/g, "/");
  if (slashed.includes("\0") || slashed.startsWith("/") || /^[a-zA-Z]:/.test(slashed)) {
    throw new LabelManifestError(
      `Path "${path}" must be relative to the classified tree, not absolute.`);
  }
  const segments = [];
  for (const segment of slashed.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      throw new LabelManifestError(`Path "${path}" escapes the classified tree.`);
    }
    segments.push(segment);
  }
  if (segments.length === 0) {
    throw new LabelManifestError(`Path "${path}" does not name a file.`);
  }
  return segments.join("/");
}

export function matchGlob(pattern, path) {
  const validPattern = validateGlobPattern(pattern);
  const normalizedPath = normalizeClassifiedPath(path);
  return compileGlob(validPattern).test(normalizedPath);
}

function validateFileRules(source, files) {
  if (files === undefined) return [];
  if (!Array.isArray(files)) {
    manifestFail(source, `"files" must be an array of rules, got ${typeName(files)}.`);
  }
  const seen = new Set();
  return files.map((rule, index) => {
    const where = `files[${index}]`;
    if (!isPlainObject(rule)) {
      manifestFail(source, `${where} must be an object, got ${typeName(rule)}.`);
    }
    rejectUnknownFields(source, where, rule, FILE_RULE_FIELDS);
    let pattern;
    try {
      pattern = validateGlobPattern(rule.pattern, `${where}.pattern`);
    } catch (err) {
      manifestFail(source, err.message.replace(/^Invalid glob [^:]+: /, `${where}.pattern `));
    }
    if (seen.has(pattern)) {
      manifestFail(source,
        `${where} repeats pattern "${pattern}". Merge the rules; duplicates are ambiguous.`);
    }
    seen.add(pattern);
    const normalized = {
      pattern,
      labels: validateManifestLabels(source, where, rule.labels),
    };
    const reason = validateReason(source, where, rule.reason);
    if (reason !== undefined) normalized.reason = reason;
    return normalized;
  });
}

function validateColumnTag(source, where, tag) {
  if (Array.isArray(tag)) {
    return { labels: validateManifestLabels(source, where, tag) };
  }
  if (isPlainObject(tag)) {
    rejectUnknownFields(source, where, tag, COLUMN_FIELDS);
    const normalized = { labels: validateManifestLabels(source, where, tag.labels) };
    const reason = validateReason(source, where, tag.reason);
    if (reason !== undefined) normalized.reason = reason;
    return normalized;
  }
  manifestFail(source,
    `${where} must be a label array or an object with labels, got ${typeName(tag)}.`);
  return undefined; // unreachable, manifestFail throws
}

function validateDatabase(source, database) {
  if (database === undefined) return { tables: Object.create(null) };
  if (!isPlainObject(database)) {
    manifestFail(source, `"database" must be an object, got ${typeName(database)}.`);
  }
  rejectUnknownFields(source, "database", database, DATABASE_FIELDS);
  if (!isPlainObject(database.tables)) {
    manifestFail(source,
      `"database.tables" must be an object mapping table names to column tags, ` +
      `got ${typeName(database.tables)}.`);
  }
  const tables = Object.create(null);
  for (const [tableName, table] of Object.entries(database.tables)) {
    const where = `database.tables.${tableName}`;
    if (!tableName.trim()) manifestFail(source, "table names must be non-empty.");
    if (!isPlainObject(table)) {
      manifestFail(source, `${where} must be an object, got ${typeName(table)}.`);
    }
    rejectUnknownFields(source, where, table, TABLE_FIELDS);
    if (!isPlainObject(table.columns)) {
      manifestFail(source,
        `${where}.columns must be an object mapping column names to labels, ` +
        `got ${typeName(table.columns)}.`);
    }
    const columns = Object.create(null);
    for (const [columnName, tag] of Object.entries(table.columns)) {
      if (!columnName.trim()) manifestFail(source, `${where} has an empty column name.`);
      columns[columnName] = validateColumnTag(source, `${where}.columns.${columnName}`, tag);
    }
    tables[tableName] = {
      defaultLabel: validateDefaultLabel(source, where, table.defaultLabel),
      columns,
    };
  }
  return { tables };
}

// Validate and normalize a manifest object. Fail-closed: anything unknown,
// mistyped, or malformed raises LabelManifestError naming the field. The
// returned manifest is a fresh normalized copy; the input is not mutated.
// A manifest that declares a public default is legal but flagged in
// warnings, because it makes silence mean public.
export function validateLabelManifest(manifest, source = "manifest") {
  if (!isPlainObject(manifest)) {
    manifestFail(source, `document must be a JSON object, got ${typeName(manifest)}.`);
  }
  rejectUnknownFields(source, "manifest", manifest, MANIFEST_FIELDS);
  if (manifest.version !== 1) {
    manifestFail(source,
      `"version" must be 1, got ${JSON.stringify(manifest.version)}. ` +
      `Refusing to guess at another manifest version.`);
  }
  const defaultLabel = validateDefaultLabel(source, "manifest", manifest.defaultLabel);
  const warnings = [];
  if (defaultLabel === "public") {
    warnings.push(
      "defaultLabel is \"public\": every unmatched file will be labeled public. " +
      "Only keep this if the whole tree is genuinely public.");
  }
  return {
    version: 1,
    defaultLabel,
    files: validateFileRules(source, manifest.files),
    database: validateDatabase(source, manifest.database),
    warnings,
  };
}

// Classify one relative path against a validated manifest. All matching
// rules contribute labels (union, never override). Returns
// { path, labels, matchedPatterns, source } where source is "manifest"
// when a rule matched and "default" when defaultLabel decided.
export function classifyFile(path, manifest) {
  const normalizedPath = normalizeClassifiedPath(path);
  const matched = (manifest.files || []).filter((rule) =>
    compileGlob(rule.pattern).test(normalizedPath));
  if (matched.length === 0) {
    return {
      path: normalizedPath,
      labels: [manifest.defaultLabel || "internal"],
      matchedPatterns: [],
      source: "default",
    };
  }
  return {
    path: normalizedPath,
    labels: unionLabels(...matched.map((rule) => rule.labels)),
    matchedPatterns: matched.map((rule) => rule.pattern),
    source: "manifest",
  };
}

function tableOrThrow(manifest, tableName) {
  const tables = (manifest.database && manifest.database.tables) || {};
  const table = tables[tableName];
  if (!table) {
    const known = Object.keys(tables);
    throw new LabelManifestError(
      `Table "${tableName}" is not in the label manifest. Known tables: ` +
      `${known.length ? known.join(", ") : "(none)"}. ` +
      `Refusing to label rows from an undeclared table.`);
  }
  return table;
}

// Labels for named columns of a declared table, for judging a query before
// it runs. Undeclared columns get the table defaultLabel and are listed in
// unknownColumns so the gap is visible instead of silent.
export function labelColumns(tableName, columnNames, manifest) {
  const table = tableOrThrow(manifest, tableName);
  if (!Array.isArray(columnNames) || columnNames.length === 0) {
    throw new TypeError("labelColumns expects a non-empty array of column names.");
  }
  const columns = {};
  const unknownColumns = [];
  for (const columnName of columnNames) {
    const tag = table.columns[columnName];
    if (tag) {
      columns[columnName] = { labels: [...tag.labels], source: "manifest" };
    } else {
      columns[columnName] = { labels: [table.defaultLabel], source: "default" };
      unknownColumns.push(columnName);
    }
  }
  return {
    table: tableName,
    labels: unionLabels(...Object.values(columns).map((column) => column.labels)),
    columns,
    unknownColumns,
  };
}

// Labels for one row object (or any object shaped like one). Same contract
// as labelColumns, driven by the keys actually present in the row.
export function labelRow(tableName, row, manifest) {
  if (!isPlainObject(row)) {
    throw new TypeError(`labelRow expects a row object, got ${typeName(row)}.`);
  }
  return labelColumns(tableName, Object.keys(row), manifest);
}

// Aggregate labels across many rows of one table.
export function labelRows(tableName, rows, manifest) {
  if (!Array.isArray(rows)) throw new TypeError("labelRows expects an array of row objects.");
  const perRow = rows.map((row) => labelRow(tableName, row, manifest));
  return {
    table: tableName,
    labels: perRow.length
      ? unionLabels(...perRow.map((row) => row.labels))
      : [tableOrThrow(manifest, tableName).defaultLabel],
    rows: perRow,
    unknownColumns: [...new Set(perRow.flatMap((row) => row.unknownColumns))],
  };
}

// ---------------------------------------------------------------------------
// 3. Value provenance tracker
// ---------------------------------------------------------------------------
//
// A LabeledValue wraps a plain value with its labels and where they came
// from. Operations return new LabeledValues whose labels are the union of
// their inputs, so taint survives reshaping: concatenating a secret into
// a sentence, joining rows into a report, picking fields, merging
// objects, and JSON round trips all keep the label.
//
// Honest limits, by design:
// - A plain (unlabeled) part mixed into an operation is treated as a
//   public literal. If code unwraps a secret to a plain string and then
//   mixes it back in, the tracker cannot know. Unwrap only at the sink,
//   after the policy verdict.
// - filter keeps the labels of every input element, including filtered
//   out ones, because which elements survive can itself reveal the
//   predicate outcome over labeled data.
// - map callbacks receive plain values. A callback that stashes a value
//   somewhere else is outside the tracker, like any unwrap.
// - JSON.stringify on a LabeledValue throws instead of silently dropping
//   the labels. Use stringifyLabeled, which keeps them.

function freezeProvenance(entries) {
  const seen = new Set();
  const deduped = [];
  for (const entry of entries) {
    const key = JSON.stringify(entry);
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(Object.freeze({ ...entry, labels: Object.freeze([...entry.labels]) }));
    }
  }
  return Object.freeze(deduped);
}

export class LabeledValue {
  constructor(value, { labels, provenance, fieldLabels = null } = {}) {
    this.value = value;
    this.labels = Object.freeze(normalizeLabels(labels, "LabeledValue labels"));
    this.provenance = freezeProvenance(provenance || []);
    this.fieldLabels = fieldLabels
      ? Object.freeze(Object.fromEntries(
          Object.entries(fieldLabels).map(([field, fieldLabelList]) =>
            [field, Object.freeze(normalizeLabels(fieldLabelList, `fieldLabels.${field}`))])))
      : null;
    Object.freeze(this);
  }

  // Fail closed: plain JSON.stringify would emit the value and drop the
  // labels without a trace. stringifyLabeled is the labeled path.
  toJSON() {
    throw new TypeError(
      "Refusing to JSON.stringify a LabeledValue: that would drop its labels. " +
      "Use stringifyLabeled to keep labels, or unwrap explicitly at a judged sink.");
  }
}

export function isLabeledValue(value) {
  return value instanceof LabeledValue;
}

function requireLabeled(value, what) {
  if (!isLabeledValue(value)) {
    throw new TypeError(
      `${what} expects a LabeledValue, got ${typeName(value)}. ` +
      `Label it at its source with labelValue, scan, manifest, or row labeling first.`);
  }
  return value;
}

// Label a value at its source. Source is required: a label with no stated
// origin is exactly the untrusted claim this module exists to replace.
export function labelValue(value, labels, source, { detail, fieldLabels } = {}) {
  if (typeof source !== "string" || !source.trim()) {
    throw new TypeError("labelValue requires a non-empty source naming where the labels came from.");
  }
  const normalized = normalizeLabels(labels, "labelValue labels");
  const entry = { kind: "source", source: source.trim(), labels: normalized };
  if (detail !== undefined) {
    if (typeof detail !== "string" || !detail.trim()) {
      throw new TypeError("labelValue detail must be a non-empty string when present.");
    }
    entry.detail = detail.trim();
  }
  return new LabeledValue(value, { labels: normalized, provenance: [entry], fieldLabels });
}

export function labelsOf(labeled) {
  return [...requireLabeled(labeled, "labelsOf").labels];
}

export function provenanceOf(labeled) {
  return requireLabeled(labeled, "provenanceOf").provenance.map((entry) => ({ ...entry }));
}

// Explicit unwrap for the moment a judged sink actually needs the value.
// Everything before that moment should stay labeled.
export function unwrap(labeled) {
  return requireLabeled(labeled, "unwrap").value;
}

function operationResult(value, inputs, operation, fieldLabels = null) {
  const labels = unionLabels(...inputs.map((input) => input.labels));
  const provenance = [
    ...inputs.flatMap((input) => input.provenance),
    { kind: "operation", source: operation, labels },
  ];
  return new LabeledValue(value, { labels, provenance, fieldLabels });
}

// A plain part is a public literal. Only strings and numbers may join a
// string operation unlabeled; anything else must arrive labeled.
function asStringPart(part, operation) {
  if (isLabeledValue(part)) {
    if (typeof part.value !== "string" && typeof part.value !== "number") {
      throw new TypeError(`${operation} parts must hold strings or numbers.`);
    }
    return { text: String(part.value), labeled: part };
  }
  if (typeof part === "string" || typeof part === "number") {
    return { text: String(part), labeled: null };
  }
  throw new TypeError(
    `${operation} parts must be LabeledValues, strings, or numbers, got ${typeName(part)}.`);
}

function literalProvenance(parts) {
  return parts.some((part) => part.labeled === null && part.text.length > 0)
    ? [labelValue("", ["public"], "literal")]
    : [];
}

export function concatLabeled(...parts) {
  if (parts.length === 0) throw new TypeError("concatLabeled expects at least one part.");
  const resolved = parts.map((part) => asStringPart(part, "concatLabeled"));
  const inputs = [
    ...resolved.filter((part) => part.labeled).map((part) => part.labeled),
    ...literalProvenance(resolved),
  ];
  const text = resolved.map((part) => part.text).join("");
  if (inputs.length === 0) return labelValue(text, ["public"], "literal");
  return operationResult(text, inputs, "concat");
}

// Tagged template: labeledTemplate`Dear ${name}, your code is ${code}`.
// Interpolated LabeledValues contribute their labels; the literal text is
// public. Calling it as a plain function throws.
export function labeledTemplate(strings, ...values) {
  if (!Array.isArray(strings) || !Array.isArray(strings.raw)) {
    throw new TypeError("labeledTemplate must be used as a tagged template literal.");
  }
  const parts = [];
  strings.forEach((chunk, index) => {
    if (chunk) parts.push(chunk);
    if (index < values.length) parts.push(values[index]);
  });
  if (parts.length === 0) return labelValue("", ["public"], "literal");
  const result = concatLabeled(...parts);
  return operationResult(result.value, [result], "template");
}

export function joinLabeled(items, separator = "") {
  if (!Array.isArray(items)) throw new TypeError("joinLabeled expects an array of items.");
  const resolved = items.map((item) => asStringPart(item, "joinLabeled"));
  const sep = asStringPart(separator, "joinLabeled separator");
  const inputs = [
    ...resolved.filter((part) => part.labeled).map((part) => part.labeled),
    ...(sep.labeled ? [sep.labeled] : []),
    ...literalProvenance([...resolved, sep]),
  ];
  const text = resolved.map((part) => part.text).join(sep.text);
  if (inputs.length === 0) return labelValue(text, ["public"], "literal");
  return operationResult(text, inputs, "join");
}

function resolveElements(items, operation) {
  if (!Array.isArray(items)) throw new TypeError(`${operation} expects an array of items.`);
  return items.map((item) => isLabeledValue(item)
    ? { value: item.value, labeled: item }
    : { value: item, labeled: null });
}

function elementInputs(resolved) {
  const inputs = resolved.filter((item) => item.labeled).map((item) => item.labeled);
  if (resolved.some((item) => item.labeled === null)) {
    inputs.push(labelValue(null, ["public"], "literal"));
  }
  return inputs;
}

// Map over labeled elements. The callback receives plain values; a
// LabeledValue it returns contributes its labels too. The result is one
// LabeledValue holding the mapped array, labeled with the union.
export function mapLabeled(items, fn) {
  if (typeof fn !== "function") throw new TypeError("mapLabeled expects a function.");
  const resolved = resolveElements(items, "mapLabeled");
  const inputs = elementInputs(resolved);
  const values = resolved.map((item, index) => {
    const mapped = fn(item.value, index);
    if (isLabeledValue(mapped)) {
      inputs.push(mapped);
      return mapped.value;
    }
    return mapped;
  });
  if (inputs.length === 0) return labelValue(values, ["public"], "literal");
  return operationResult(values, inputs, "map");
}

// Filter labeled elements. Result labels cover every input element, kept
// or not, plus any LabeledValue predicate result: selection is a channel.
export function filterLabeled(items, fn) {
  if (typeof fn !== "function") throw new TypeError("filterLabeled expects a function.");
  const resolved = resolveElements(items, "filterLabeled");
  const inputs = elementInputs(resolved);
  const values = [];
  resolved.forEach((item, index) => {
    const verdict = fn(item.value, index);
    const keep = isLabeledValue(verdict) ? Boolean(verdict.value) : Boolean(verdict);
    if (isLabeledValue(verdict)) inputs.push(verdict);
    if (keep) values.push(item.value);
  });
  if (inputs.length === 0) return labelValue(values, ["public"], "literal");
  return operationResult(values, inputs, "filter");
}

function requireObjectValue(labeled, operation) {
  requireLabeled(labeled, operation);
  if (!isPlainObject(labeled.value)) {
    throw new TypeError(`${operation} expects a LabeledValue holding a plain object.`);
  }
  return labeled;
}

// Pick fields from a labeled object. When the value carries per-field
// labels (from row labeling), only the picked fields contribute, so
// picking the public id out of a pii row stays public. Without per-field
// labels the whole value label applies, fail-closed.
export function pickLabeled(labeled, keys) {
  requireObjectValue(labeled, "pickLabeled");
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new TypeError("pickLabeled expects a non-empty array of keys.");
  }
  const picked = {};
  const fieldLabels = {};
  const extraInputs = [];
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(labeled.value, key)) {
      throw new TypeError(`pickLabeled: key "${key}" is not present in the labeled object.`);
    }
    const raw = labeled.value[key];
    if (isLabeledValue(raw)) {
      picked[key] = raw.value;
      fieldLabels[key] = [...raw.labels];
      extraInputs.push(raw);
    } else {
      picked[key] = raw;
      fieldLabels[key] = labeled.fieldLabels && labeled.fieldLabels[key]
        ? [...labeled.fieldLabels[key]]
        : [...labeled.labels];
    }
  }
  const labels = unionLabels(...Object.values(fieldLabels));
  const provenance = [
    ...labeled.provenance,
    ...extraInputs.flatMap((input) => input.provenance),
    { kind: "operation", source: "pick", labels },
  ];
  return new LabeledValue(picked, { labels, provenance, fieldLabels });
}

// Shallow-merge labeled objects. Later objects win per key, including
// their per-field label for that key. Overall labels are the union of
// every input, even for keys that were overwritten, because the merge
// still read them.
export function mergeLabeled(...objects) {
  if (objects.length === 0) throw new TypeError("mergeLabeled expects at least one object.");
  objects.forEach((object) => requireObjectValue(object, "mergeLabeled"));
  const merged = {};
  const fieldLabels = {};
  const extraInputs = [];
  for (const object of objects) {
    for (const [key, raw] of Object.entries(object.value)) {
      if (isLabeledValue(raw)) {
        merged[key] = raw.value;
        fieldLabels[key] = [...raw.labels];
        extraInputs.push(raw);
      } else {
        merged[key] = raw;
        fieldLabels[key] = object.fieldLabels && object.fieldLabels[key]
          ? [...object.fieldLabels[key]]
          : [...object.labels];
      }
    }
  }
  return operationResult(merged, [...objects, ...extraInputs], "merge", fieldLabels);
}

// Deep-unwrap nested LabeledValues for JSON encoding, collecting every
// label found on the way down. Cycles throw, as JSON.stringify would.
function deepUnwrap(value, seen, collected) {
  if (isLabeledValue(value)) {
    collected.push(value);
    return deepUnwrap(value.value, seen, collected);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) throw new TypeError("stringifyLabeled: circular structure.");
    seen.add(value);
    const out = value.map((item) => deepUnwrap(item, seen, collected));
    seen.delete(value);
    return out;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) throw new TypeError("stringifyLabeled: circular structure.");
    seen.add(value);
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = deepUnwrap(item, seen, collected);
    }
    seen.delete(value);
    return out;
  }
  return value;
}

export function stringifyLabeled(labeled, space) {
  requireLabeled(labeled, "stringifyLabeled");
  const collected = [];
  const plain = deepUnwrap(labeled.value, new Set(), collected);
  const text = JSON.stringify(plain, null, space);
  if (text === undefined) {
    throw new TypeError("stringifyLabeled: value has no JSON representation.");
  }
  return operationResult(text, [labeled, ...collected], "json-stringify");
}

export function parseLabeled(labeled) {
  requireLabeled(labeled, "parseLabeled");
  if (typeof labeled.value !== "string") {
    throw new TypeError("parseLabeled expects a LabeledValue holding a JSON string.");
  }
  let parsed;
  try {
    parsed = JSON.parse(labeled.value);
  } catch (err) {
    throw new TypeError(`parseLabeled: invalid JSON (${err.message}).`);
  }
  return operationResult(parsed, [labeled], "json-parse");
}

// The only way labels go down. Requires strictly weaker labels, a reason,
// an approver, and an onAudit callback. The audit event is delivered
// before the downgraded value exists for the caller, and if the callback
// throws, no downgraded value is returned at all.
export function declassify(labeled, { labels, reason, approver, onAudit, now } = {}) {
  requireLabeled(labeled, "declassify");
  const toLabels = normalizeLabels(labels, "declassify labels");
  if (typeof reason !== "string" || reason.trim().length < 8) {
    throw new TypeError("declassify requires a reason of at least 8 characters.");
  }
  if (typeof approver !== "string" || !approver.trim()) {
    throw new TypeError("declassify requires a named approver.");
  }
  if (typeof onAudit !== "function") {
    throw new TypeError(
      "declassify requires an onAudit callback: no audit sink, no downgrade.");
  }
  if (maxLabelRank(toLabels) >= maxLabelRank(labeled.labels)) {
    throw new TypeError(
      `declassify must strictly weaken labels: ${labeled.labels.join(", ")} ` +
      `to ${toLabels.join(", ")} is not a downgrade.`);
  }
  const at = now ? new Date(now()).toISOString() : new Date().toISOString();
  const event = Object.freeze({
    type: "declassify",
    at,
    approver: approver.trim(),
    reason: reason.trim(),
    fromLabels: Object.freeze([...labeled.labels]),
    toLabels: Object.freeze([...toLabels]),
    sources: Object.freeze(
      [...new Set(labeled.provenance.map((entry) => entry.source))]),
  });
  onAudit(event);
  const provenance = [
    ...labeled.provenance,
    {
      kind: "declassify",
      source: "declassify",
      labels: toLabels,
      detail: `approved by ${event.approver}: ${event.reason}`,
    },
  ];
  return new LabeledValue(labeled.value, {
    labels: toLabels,
    provenance,
    fieldLabels: null,
  });
}

// Convenience tracker binding the sources and operations together, with
// an audit sink for declassification. onAudit receives every event; the
// tracker also keeps them in auditEvents for inspection.
export function createLabelTracker({ onAudit, now } = {}) {
  const auditEvents = [];
  const emitAudit = (event) => {
    auditEvents.push(event);
    if (typeof onAudit === "function") onAudit(event);
  };
  return {
    auditEvents,
    label: labelValue,
    // Scan text and label it. A clean scan is labeled internal by
    // default, not public: absence of a known pattern is not proof.
    // Pass cleanLabel "public" only for text the operator vouches for.
    fromScan(text, source, { cleanLabel = "internal" } = {}) {
      const scan = scanForSecrets(text);
      const labels = scan.labels.length > 0 ? scan.labels : [cleanLabel];
      const detail = scan.findings.length > 0
        ? `patterns: ${[...new Set(scan.findings.map((f) => f.patternId))].join(", ")}`
        : "no known credential pattern matched";
      return labelValue(text, labels, source, { detail });
    },
    // Classify a file by manifest and scan its contents; union wins, so
    // a secret found in a public folder is still secret, and a secret
    // folder stays secret even when the scan sees nothing.
    fromFile(path, contents, manifest) {
      const classification = classifyFile(path, manifest);
      const scan = scanForSecrets(contents);
      const labels = scan.labels.length > 0
        ? unionLabels(classification.labels, scan.labels)
        : classification.labels;
      return labelValue(contents, labels, `file:${classification.path}`, {
        detail: classification.matchedPatterns.length > 0
          ? `manifest patterns: ${classification.matchedPatterns.join(", ")}`
          : `manifest default label ${classification.labels.join(", ")}`,
      });
    },
    // Label a database row with per-field labels, so pickLabeled can
    // later extract a public field without inheriting the row label.
    fromRow(tableName, row, manifest) {
      const labeled = labelRow(tableName, row, manifest);
      const fieldLabels = Object.fromEntries(
        Object.entries(labeled.columns).map(([column, info]) => [column, info.labels]));
      return labelValue(row, labeled.labels, `db:${tableName}`, { fieldLabels });
    },
    concat: concatLabeled,
    template: labeledTemplate,
    join: joinLabeled,
    map: mapLabeled,
    filter: filterLabeled,
    pick: pickLabeled,
    merge: mergeLabeled,
    stringify: stringifyLabeled,
    parse: parseLabeled,
    declassify(labeled, options = {}) {
      return declassify(labeled, { ...options, onAudit: emitAudit, now });
    },
  };
}
