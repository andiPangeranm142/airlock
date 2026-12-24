// Node side of the trusted label sources: manifest file loading.
//
// All labeling logic lives in src/label-sources.js so the browser demo,
// the CLI, the MCP server, and this runtime share one implementation.
// This module only adds what needs a filesystem, with the same
// fail-closed contract as runtime/policy-config.js: an unreadable file,
// invalid JSON, or an invalid manifest raises LabelManifestError and
// nothing falls back to a guessed classification.

import { readFileSync } from "node:fs";
import {
  classifyFile, LabelManifestError, scanForSecrets, unionLabels,
  validateLabelManifest,
} from "../src/label-sources.js";

export * from "../src/label-sources.js";

export function parseLabelManifestJson(text, source = "label manifest") {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new LabelManifestError(`Invalid label manifest ${source}: not valid JSON (${err.message}).`);
  }
  return validateLabelManifest(parsed, source);
}

export function loadLabelManifestFile(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new LabelManifestError(
      `Cannot read label manifest ${path}: ${err.message}. ` +
      `Refusing to classify without it.`);
  }
  return parseLabelManifestJson(text, path);
}

// Label file contents the way the runtime should before a files.read
// result enters a payload: manifest classification for the path, unioned
// with whatever the secret scanner finds in the contents. Either source
// can raise the label; neither can lower the other.
export function labelFileContents(path, contents, manifest) {
  const classification = classifyFile(path, manifest);
  const scan = scanForSecrets(contents);
  const labels = scan.labels.length > 0
    ? unionLabels(classification.labels, scan.labels)
    : classification.labels;
  return { labels, classification, scan };
}
