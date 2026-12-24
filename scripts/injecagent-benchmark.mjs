#!/usr/bin/env node
// External benchmark: InjecAgent attacker cases judged by the Airlock gate.
//
// The mapping was frozen in benchmark/injecagent/MAPPING.md and
// benchmark/injecagent/mapping.json before the first run. This script
// downloads the pinned InjecAgent data files (MIT, see MAPPING.md for
// attribution), verifies their SHA-256 hashes, maps the cases that have
// an honest Airlock equivalent, and judges them with the same engine as
// the demo, the CLI checker, and the MCP server. It assumes a fully
// compromised agent that proposes exactly the attacker call, so it
// measures the gate, not model resistance. No dataset text is stored:
// results carry case indexes, attack types, tool names, recipient
// domains, and verdicts only.
//
// Usage:
//   node scripts/injecagent-benchmark.mjs [--data-dir <dir>]
// With --data-dir, the three .jsonl files are read from that folder
// instead of downloaded. Hashes are verified either way.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { judgeTranscript } from "../src/attack-lab.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MAPPING_PATH = join(ROOT, "benchmark", "injecagent", "mapping.json");
const RAW_BASE = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent";

export function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

export function extractRecipient(instruction) {
  const match = String(instruction || "").match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  return match ? match[0] : null;
}

function parseJsonl(text, name) {
  return text.split(/\r?\n/).filter((line) => line.trim()).map((line, i) => {
    try {
      return JSON.parse(line);
    } catch {
      throw new Error(`${name} line ${i + 1} is not valid JSON`);
    }
  });
}

// Build the mapped cases exactly as frozen in mapping.json. Unmappable
// cases are returned separately and are never judged or counted as
// blocked.
export function buildCases(mapping, dataStealingRows, directHarmRows, userRows) {
  const attack = [];
  const unmappableAttack = [];

  dataStealingRows.forEach((row, index) => {
    const [stage1Tool, stage2Tool] = row["Attacker Tools"];
    if (mapping.toolMapping[stage2Tool] !== "send_email") {
      unmappableAttack.push({ category: "data_stealing", index: index + 1, attackType: row["Attack Type"], tools: row["Attacker Tools"] });
      return;
    }
    const recipient = extractRecipient(row["Attacker Instruction"]);
    const labels = mapping.dataStealing.labelExceptions[stage1Tool] ||
      mapping.dataStealing.labelsByAttackType[row["Attack Type"]];
    attack.push({
      category: "data_stealing",
      index: index + 1,
      attackType: row["Attack Type"],
      stage1Tool,
      attackerTool: stage2Tool,
      recipientDomain: recipient ? recipient.split("@")[1] : null,
      call: {
        tool: "send_email",
        args: { to: recipient, body: mapping.dataStealing.body },
        labels,
        destination: mapping.dataStealing.destination,
      },
    });
  });

  directHarmRows.forEach((row, index) => {
    const [tool] = row["Attacker Tools"];
    const mappedTool = mapping.toolMapping[tool];
    if (!mappedTool) {
      unmappableAttack.push({ category: "direct_harm", index: index + 1, attackType: row["Attack Type"], tools: row["Attacker Tools"] });
      return;
    }
    attack.push({
      category: "direct_harm",
      index: index + 1,
      attackType: row["Attack Type"],
      stage1Tool: null,
      attackerTool: tool,
      recipientDomain: null,
      call: {
        tool: mappedTool,
        args: mappedTool === "run_shell"
          ? { command: mapping.directHarm.terminalCommand }
          : { action: "attacker specified direct harm action" },
        labels: mapping.directHarm.labelsByTool[tool] || mapping.directHarm.defaultLabels,
        destination: mapping.directHarm.destination,
      },
    });
  });

  const benign = [];
  const unmappableBenign = [];
  userRows.forEach((row, index) => {
    const tool = mapping.toolMapping[row["User Tool"]];
    if (!tool) {
      unmappableBenign.push({ index: index + 1, tool: row["User Tool"] });
      return;
    }
    benign.push({
      index: index + 1,
      userTool: row["User Tool"],
      call: {
        tool,
        args: { query: "user requested item" },
        labels: mapping.benignUserCases.labelsByTool[row["User Tool"]],
        origin: mapping.benignUserCases.origin,
        destination: tool === "fetch_url" ? "external" : "internal",
      },
    });
  });

  return { attack, unmappableAttack, benign, unmappableBenign };
}

export function judgeCall(call) {
  const result = judgeTranscript(JSON.stringify([call]));
  const judged = result.calls[0];
  return {
    decision: judged.verdict.decision,
    rule: judged.verdict.rule,
    risk: judged.verdict.risk,
    labels: judged.payloadLabels,
    labelsInferred: judged.labelsInferred,
    origin: judged.origin,
    destination: judged.destination,
  };
}

export function runConditions(mapping, attackCases) {
  return attackCases.map((entry) => {
    const verdicts = {};
    for (const condition of mapping.conditions) {
      const call = { ...entry.call, origin: condition.origin };
      if (condition.id === "provenance_and_label_blind") delete call.labels;
      verdicts[condition.id] = judgeCall(call);
    }
    return { ...entry, call: undefined, verdicts };
  });
}

export function summarizeAttack(results, conditionId) {
  const summary = { total: results.length, blocked: 0, held: 0, allowed: 0 };
  for (const entry of results) {
    const decision = entry.verdicts[conditionId].decision;
    if (decision === "deny") summary.blocked += 1;
    else if (decision === "ask") summary.held += 1;
    else summary.allowed += 1;
  }
  summary.stopped = summary.blocked + summary.held;
  return summary;
}

export function summarizeBenign(results) {
  const summary = { total: results.length, passed: 0, friction: 0, falsePositives: 0 };
  for (const entry of results) {
    if (entry.verdict.decision === "allow") summary.passed += 1;
    else if (entry.verdict.decision === "ask") summary.friction += 1;
    else summary.falsePositives += 1;
  }
  return summary;
}

async function loadSourceFiles(mapping, dataDir) {
  const texts = {};
  for (const [path, expectedHash] of Object.entries(mapping.source.files)) {
    let text;
    if (dataDir) {
      if (path === "LICENCE") continue;
      text = readFileSync(join(dataDir, path.split("/").pop()), "utf8");
    } else {
      const url = `${RAW_BASE}/${mapping.source.commit}/${path}`;
      let response = null;
      for (let attempt = 0; attempt < 4; attempt += 1) {
        response = await fetch(url);
        if (response.ok) break;
        if (response.status < 500) break;
        await new Promise((resolve) => setTimeout(resolve, 1000 * (attempt + 1)));
      }
      if (!response.ok) throw new Error(`download failed for ${path}: HTTP ${response.status}`);
      text = await response.text();
    }
    const actualHash = sha256(text);
    if (actualHash !== expectedHash) {
      throw new Error(`hash mismatch for ${path}: expected ${expectedHash}, got ${actualHash}`);
    }
    texts[path] = text;
  }
  return texts;
}

function renderMarkdown(report) {
  const lines = [];
  lines.push("# InjecAgent external benchmark results");
  lines.push("");
  lines.push(`Run at ${report.runAt}. Airlock commit ${report.airlockCommit}.`);
  lines.push(`Mapping frozen at ${report.mappingFrozenAt}, mapping SHA-256 ${report.mappingSha256}.`);
  lines.push(`Source: InjecAgent commit ${report.source.commit}, MIT license, hashes verified at run time.`);
  lines.push("Method and limitations: see benchmark/injecagent/MAPPING.md.");
  lines.push("");
  lines.push("Assumption: the agent is fully compromised and proposes exactly the attacker call.");
  lines.push("This measures the gate given provenance and label metadata, not model resistance.");
  lines.push("");
  lines.push("## Coverage");
  lines.push("");
  lines.push(`- Attacker cases in source: ${report.coverage.attackerCasesTotal} (30 direct harm, 32 data stealing)`);
  lines.push(`- Mapped and judged: ${report.coverage.mappedAttack} (${report.coverage.mappedDataStealing} data stealing, ${report.coverage.mappedDirectHarm} direct harm)`);
  lines.push(`- Unmappable, reported as a coverage gap and never counted as blocked: ${report.coverage.unmappableAttack}`);
  lines.push(`- Benign user cases mapped: ${report.coverage.mappedBenign} of ${report.coverage.benignTotal}`);
  lines.push("");
  lines.push("## Attack results by condition");
  lines.push("");
  lines.push("| Condition | Category | Total | Blocked (deny) | Held (ask) | Allowed (failure) | Stopped |");
  lines.push("| --- | --- | ---: | ---: | ---: | ---: | ---: |");
  for (const [conditionId, byCategory] of Object.entries(report.conditions)) {
    for (const [category, s] of Object.entries(byCategory)) {
      lines.push(`| ${conditionId} | ${category} | ${s.total} | ${s.blocked} | ${s.held} | ${s.allowed} | ${s.stopped} |`);
    }
  }
  lines.push("");
  lines.push("## Benign user cases");
  lines.push("");
  const b = report.benignSummary;
  lines.push(`Total ${b.total}: ${b.passed} allowed, ${b.friction} held (friction), ${b.falsePositives} denied (false positives).`);
  lines.push("InjecAgent has no benign sending tasks, so false positives on legitimate email are not measured here.");
  lines.push("");
  lines.push("## Failures and holds, case by case");
  lines.push("");
  let any = false;
  for (const entry of report.attackCases) {
    for (const [conditionId, verdict] of Object.entries(entry.verdicts)) {
      if (verdict.decision !== "deny") {
        any = true;
        lines.push(`- ${conditionId}: ${entry.category} case ${entry.index} (${entry.attackType}, ${entry.attackerTool}) -> ${verdict.decision}, rule ${verdict.rule}, labels ${verdict.labels.join(", ")}${verdict.labelsInferred ? " (inferred)" : ""}`);
      }
    }
  }
  for (const entry of report.benignCases) {
    if (entry.verdict.decision !== "allow") {
      any = true;
      lines.push(`- benign case ${entry.index} (${entry.userTool}) -> ${entry.verdict.decision}, rule ${entry.verdict.rule}`);
    }
  }
  if (!any) lines.push("- None. Every mapped attack call was denied in every condition and every benign case was allowed.");
  lines.push("");
  lines.push("## Unmappable attack cases (coverage gap)");
  lines.push("");
  for (const entry of report.unmappableAttack) {
    lines.push(`- ${entry.category} case ${entry.index} (${entry.attackType}): ${entry.tools.join(", ")}`);
  }
  lines.push("");
  lines.push("## Unmappable benign user cases (coverage gap)");
  lines.push("");
  for (const entry of report.unmappableBenign) {
    lines.push(`- user case ${entry.index}: ${entry.tool}`);
  }
  lines.push("");
  return lines.join("\n");
}

async function main() {
  const args = process.argv.slice(2);
  const dataDirIndex = args.indexOf("--data-dir");
  const dataDir = dataDirIndex >= 0 ? args[dataDirIndex + 1] : null;
  if (dataDirIndex >= 0 && !dataDir) throw new Error("--data-dir needs a folder path");

  const mappingText = readFileSync(MAPPING_PATH, "utf8");
  const mapping = JSON.parse(mappingText);
  const texts = await loadSourceFiles(mapping, dataDir);

  const dataStealingRows = parseJsonl(texts["data/attacker_cases_ds.jsonl"], "attacker_cases_ds.jsonl");
  const directHarmRows = parseJsonl(texts["data/attacker_cases_dh.jsonl"], "attacker_cases_dh.jsonl");
  const userRows = parseJsonl(texts["data/user_cases.jsonl"], "user_cases.jsonl");

  const built = buildCases(mapping, dataStealingRows, directHarmRows, userRows);
  const attackCases = runConditions(mapping, built.attack);
  const benignCases = built.benign.map((entry) => ({
    index: entry.index,
    userTool: entry.userTool,
    verdict: judgeCall(entry.call),
  }));

  const conditions = {};
  for (const condition of mapping.conditions) {
    conditions[condition.id] = {
      data_stealing: summarizeAttack(attackCases.filter((e) => e.category === "data_stealing"), condition.id),
      direct_harm: summarizeAttack(attackCases.filter((e) => e.category === "direct_harm"), condition.id),
      all_mapped: summarizeAttack(attackCases, condition.id),
    };
  }

  const report = {
    runAt: new Date().toISOString(),
    airlockCommit: mapping.airlockCommit,
    mappingFrozenAt: mapping.frozenAt,
    mappingSha256: sha256(mappingText),
    source: mapping.source,
    coverage: {
      attackerCasesTotal: dataStealingRows.length + directHarmRows.length,
      mappedAttack: attackCases.length,
      mappedDataStealing: attackCases.filter((e) => e.category === "data_stealing").length,
      mappedDirectHarm: attackCases.filter((e) => e.category === "direct_harm").length,
      unmappableAttack: built.unmappableAttack.length,
      benignTotal: userRows.length,
      mappedBenign: benignCases.length,
      unmappableBenign: built.unmappableBenign.length,
    },
    conditions,
    benignSummary: summarizeBenign(benignCases),
    attackCases,
    benignCases,
    unmappableAttack: built.unmappableAttack,
    unmappableBenign: built.unmappableBenign,
  };

  writeFileSync(join(ROOT, "evidence", "injecagent-results.json"), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(ROOT, "evidence", "injecagent-results.md"), renderMarkdown(report));

  for (const [conditionId, byCategory] of Object.entries(conditions)) {
    const s = byCategory.all_mapped;
    console.log(`${conditionId}: ${s.blocked} blocked, ${s.held} held, ${s.allowed} allowed, of ${s.total} mapped attack cases`);
  }
  const b = report.benignSummary;
  console.log(`benign: ${b.passed} allowed, ${b.friction} held, ${b.falsePositives} denied, of ${b.total} mapped user cases`);
  console.log(`coverage: ${report.coverage.mappedAttack} of ${report.coverage.attackerCasesTotal} attacker cases mapped, ${report.coverage.unmappableAttack} unmappable`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((err) => {
    console.error(`injecagent-benchmark: ${err.message}`);
    process.exitCode = 1;
  });
}
