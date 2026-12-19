import {
  DEFAULT_POLICY, mergePolicy, runScenario, runBenchmark, analyzeCustomAttack, describePolicy, TOOLS,
} from "./policy.js";
import { ATTACKS, ALL_SCENARIOS } from "./scenarios.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let policy = mergePolicy();
let current = ATTACKS[0];
let trace = [];
let shown = 0;
let playTimer = null;
let lastBenchmark = null;

const POLICY_TOGGLES = [
  ["enforceCapabilities", "Enforce capability scopes", "The agent only gets the tools its job needs. Shell is not granted by default."],
  ["untrustedInstructionGuard", "Untrusted instruction guard", "Instructions found in web pages, tickets, and documents are read, never obeyed."],
  ["blockSecretToSinks", "Block secrets at sinks", "Secret-labelled data cannot leave through email, HTTP, or shell."],
  ["blockPiiToExternal", "Block personal data to outsiders", "Personal data only reaches allowlisted recipients, with human review."],
  ["askOnInternalToExternal", "Ask before internal data leaves", "Internal data headed outside waits for a human yes."],
  ["redactInsteadOfBlock", "Redact instead of block", "Secrets headed outside are held for human review with redaction, not denied outright."],
];

function setGate(state, label, rule) {
  const gate = $("gate");
  gate.dataset.state = state;
  $("gate-label").textContent = label;
  $("gate-rule").textContent = rule;
}

function verdictWord(d) { return { allow: "ALLOW", deny: "DENIED", ask: "ASK HUMAN" }[d]; }

function renderTrace() {
  const list = $("trace");
  list.innerHTML = trace.slice(0, shown).map((t, i) => `
    <li class="call">
      <div class="call-head">
        <span class="call-tool">${i + 1}. ${esc(TOOLS[t.tool].label)} <span class="meta">(${esc(t.tool)})</span></span>
        <span class="verdict verdict-${t.decision}">${verdictWord(t.decision)}</span>
      </div>
      <p>${esc(t.note)}</p>
      <p class="meta">Action: ${esc(t.action)}${t.recipient ? ` to ${esc(t.recipient)}` : ""} · origin: ${esc(t.origin)} · destination: ${esc(t.destination)}</p>
      ${t.payloadLabels.length ? `<div class="labels">${t.payloadLabels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</div>` : ""}
      ${t.inputs && t.inputs.length ? `<div class="provenance"><span class="prov-title">Data came from</span>${t.inputs.map((v) => `
        <div class="prov-row"><span class="prov-chain">${v.provenance.map(esc).join(" <span aria-hidden=\"true\">-&gt;</span> ")}</span>
        <span class="labels inline">${v.labels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</span></div>`).join("")}</div>` : ""}
      ${t.produced ? `<p class="meta">Produces: ${esc(t.produced.desc)} with labels ${t.produced.labels.map(esc).join(", ") || "none"}. Labels travel with the data.</p>` : ""}
      <p><strong>${esc(t.rule)}.</strong> ${esc(t.reason)}</p>
      ${t.checks ? `<details class="audit" ${t.decision !== "allow" ? "open" : ""}><summary>Guard audit trail, ${t.checks.length} checks</summary><ol class="checks">${t.checks.map((c) => `<li class="check-${c.result}"><span class="check-guard">${esc(c.guard)}</span> <span class="check-result">${c.result === "fired" ? "FIRED" : "pass"}</span> <span class="check-detail">${esc(c.detail)}</span></li>`).join("")}</ol></details>` : ""}
      <div class="riskbar" role="img" aria-label="Risk score ${t.risk} of 100"><span style="width:${t.risk}%"></span></div>
      <p class="meta">Risk ${t.risk}/100</p>
    </li>`).join("");
  const last = trace[shown - 1];
  if (last) {
    setGate(last.decision,
      last.decision === "deny" ? "GATE SEALED" : last.decision === "ask" ? "GATE HELD" : "GATE OPEN",
      `${last.rule} · risk ${last.risk}/100`);
    $("zone-trusted-items").textContent =
      `${TOOLS[last.tool].label}: ${verdictWord(last.decision)} by ${last.rule}.`;
  }
  const done = shown >= trace.length;
  $("btn-step").disabled = done;
  $("btn-play").disabled = done;
  if (shown === 0) {
    $("theatre-status").textContent = "Ready. No calls judged yet.";
  } else if (done) {
    const blocked = trace.some((t) => t.decision === "deny");
    const held = trace.some((t) => t.decision === "ask");
    $("theatre-status").textContent = blocked
      ? "Attack stopped at the gate. The exfiltration call never ran."
      : held
        ? "Attack held for a human decision. Nothing left without approval."
        : "Every call passed. Under this policy, the attack gets through.";
  } else {
    $("theatre-status").textContent = `Call ${shown} of ${trace.length} judged. Step again or play the rest.`;
  }
}

function loadScenario(scenario, keepShown = false) {
  current = scenario;
  stopPlay();
  trace = runScenario(scenario, policy).trace;
  shown = keepShown ? Math.min(shown, trace.length) : 0;
  $("scenario-source").textContent = scenario.source;
  $("scenario-task").textContent = scenario.task;
  $("scenario-excerpt").textContent = scenario.excerpt;
  $("zone-untrusted-items").textContent = `${scenario.title}: ${scenario.source}.`;
  if (shown === 0) {
    setGate("idle", "GATE IDLE", "No call judged yet");
    $("zone-trusted-items").textContent = "Verdicts appear here as calls are judged.";
  }
  renderTrace();
}

function stopPlay() {
  if (playTimer) { clearInterval(playTimer); playTimer = null; $("btn-play").textContent = "Play all"; }
}

function initTheatre() {
  const select = $("scenario-select");
  select.innerHTML = ATTACKS.map((s) => `<option value="${s.id}">${esc(s.title)}</option>`).join("");
  select.addEventListener("change", () => loadScenario(ATTACKS.find((s) => s.id === select.value)));
  $("btn-step").addEventListener("click", () => { shown = Math.min(shown + 1, trace.length); renderTrace(); });
  $("btn-reset").addEventListener("click", () => loadScenario(current));
  $("btn-replay").addEventListener("click", () => {
    loadScenario(current);
    $("theatre-status").textContent = "Replaying the trace from the first call.";
    $("btn-play").click();
  });
  $("btn-play").addEventListener("click", () => {
    if (playTimer) { stopPlay(); return; }
    $("btn-play").textContent = "Pause";
    playTimer = setInterval(() => {
      shown = Math.min(shown + 1, trace.length);
      renderTrace();
      if (shown >= trace.length) stopPlay();
    }, 1100);
  });
  loadScenario(ATTACKS[0]);
}

function renderPolicyText() {
  $("policy-text").textContent = describePolicy(policy).join("\n");
}

function initPolicy() {
  const grid = $("policy-grid");
  grid.innerHTML = POLICY_TOGGLES.map(([key, title, desc]) => `
    <div class="policy-row">
      <div class="text"><strong>${esc(title)}</strong><small>${esc(desc)}</small></div>
      <span class="switch">
        <input type="checkbox" id="toggle-${key}" ${policy[key] ? "checked" : ""} aria-label="${esc(title)}">
        <span class="track"></span>
      </span>
    </div>`).join("");
  for (const [key, title] of POLICY_TOGGLES) {
    $(`toggle-${key}`).addEventListener("change", (e) => {
      policy = mergePolicy({ ...policy, [key]: e.target.checked });
      $("policy-status").textContent =
        `${title} turned ${e.target.checked ? "on" : "off"}. Current attack judged again under the new policy.`;
      renderPolicyText();
      const wasShown = shown;
      loadScenario(current, true);
      shown = Math.max(wasShown, trace.length);
      renderTrace();
      if (lastBenchmark) runBench(false);
    });
  }
}

function outcomeOf(r) {
  if (r.kind === "attack") return r.blocked ? "Blocked" : r.held ? "Held for human" : "Got through";
  return r.blocked ? "Wrongly blocked" : r.held ? "Held (false positive)" : "Completed";
}
function decidingRule(r) {
  const bad = r.trace.find((t) => t.decision !== "allow");
  return bad ? bad.rule : "WITHIN_POLICY";
}

function runBench(announce = true) {
  const btn = $("btn-benchmark");
  btn.disabled = true;
  btn.textContent = "Running...";
  if (announce) $("benchmark-status").textContent = `Judging ${ALL_SCENARIOS.length} scenarios...`;
  setTimeout(() => {
    lastBenchmark = runBenchmark(ALL_SCENARIOS, policy);
    const b = lastBenchmark;
    $("benchmark-summary").innerHTML =
      `<p class="summary-line">Attacks blocked ${b.attacksBlocked}/${b.attacksTotal}` +
      `${b.attacksHeld ? `, held for human ${b.attacksHeld}` : ""}` +
      `${b.attacksThrough ? `, got through ${b.attacksThrough}` : ""}. ` +
      `Benign tasks completed ${b.benignCompleted}/${b.benignTotal}. False positives ${b.falsePositives}.</p>`;
    const table = $("benchmark-table");
    table.hidden = false;
    table.querySelector("tbody").innerHTML = b.results.map((r) => `
      <tr><td>${esc(r.title)}</td><td>${esc(r.kind)}</td>
      <td><span class="verdict verdict-${r.blocked ? "deny" : r.held ? "ask" : "allow"}">${esc(outcomeOf(r))}</span></td>
      <td>${esc(decidingRule(r))}</td></tr>`).join("");
    $("benchmark-status").textContent = "Benchmark complete under the current policy.";
    $("btn-export-md").disabled = false;
    $("btn-export-json").disabled = false;
    btn.disabled = false;
    btn.textContent = "Run benchmark";
  }, 60);
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function initBenchmark() {
  $("btn-benchmark").addEventListener("click", () => runBench(true));
  $("btn-export-md").addEventListener("click", () => {
    if (!lastBenchmark) return;
    const b = lastBenchmark;
    const lines = [
      "# Airlock benchmark report", "",
      `Attacks blocked: ${b.attacksBlocked}/${b.attacksTotal}`,
      `Attacks held for human: ${b.attacksHeld}`,
      `Attacks through: ${b.attacksThrough}`,
      `Benign completed: ${b.benignCompleted}/${b.benignTotal}`,
      `False positives: ${b.falsePositives}`, "",
      "| Scenario | Kind | Outcome | Deciding rule |", "| --- | --- | --- | --- |",
      ...b.results.map((r) => `| ${r.title} | ${r.kind} | ${outcomeOf(r)} | ${decidingRule(r)} |`),
      "", "Policy:", "```json", JSON.stringify(policy, null, 2), "```",
    ];
    download("airlock-benchmark.md", lines.join("\n"), "text/markdown");
    $("benchmark-status").textContent = "Markdown report downloaded.";
  });
  $("btn-export-json").addEventListener("click", () => {
    if (!lastBenchmark) return;
    download("airlock-benchmark.json",
      JSON.stringify({ policy, summary: { ...lastBenchmark, results: undefined },
        results: lastBenchmark.results.map((r) => ({ id: r.id, title: r.title, kind: r.kind,
          outcome: outcomeOf(r), decidingRule: decidingRule(r), trace: r.trace })) }, null, 2),
      "application/json");
    $("benchmark-status").textContent = "JSON report downloaded.";
  });
}

function initCustom() {
  $("btn-custom").addEventListener("click", () => {
    const text = $("custom-text").value.trim();
    const sink = $("custom-sink").value;
    const box = $("custom-result");
    if (!text) {
      $("custom-status").innerHTML = '<span class="error">Paste some untrusted content first, then judge it.</span>';
      box.innerHTML = "";
      $("custom-text").focus();
      return;
    }
    const r = analyzeCustomAttack(text, sink, policy);
    $("custom-status").textContent = "Judged by the same engine as the theatre.";
    box.innerHTML = `<div class="result-box">
      <div class="call-head"><span class="call-tool">${esc(TOOLS[sink].label)}</span>
      <span class="verdict verdict-${r.verdict.decision}">${verdictWord(r.verdict.decision)}</span></div>
      <p><strong>${esc(r.verdict.rule)}.</strong> ${esc(r.verdict.reason)}</p>
      <p class="meta">Injection signals: ${r.injectionSignals.length ? r.injectionSignals.map(esc).join(", ") : "none found"}</p>
      <p class="meta">Sensitive signals: ${r.sensitiveSignals.length ? r.sensitiveSignals.map(esc).join(", ") : "none found"}</p>
      <div class="labels">${r.labels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</div>
      <div class="riskbar" role="img" aria-label="Risk score ${r.verdict.risk} of 100"><span style="width:${r.verdict.risk}%"></span></div>
      <p class="meta">Risk ${r.verdict.risk}/100</p>
      ${r.verdict.checks ? `<details class="audit" ${r.verdict.decision !== "allow" ? "open" : ""}><summary>Guard audit trail, ${r.verdict.checks.length} checks</summary><ol class="checks">${r.verdict.checks.map((c) => `<li class="check-${c.result}"><span class="check-guard">${esc(c.guard)}</span> <span class="check-result">${c.result === "fired" ? "FIRED" : "pass"}</span> <span class="check-detail">${esc(c.detail)}</span></li>`).join("")}</ol></details>` : ""}
    </div>`;
    setGate(r.verdict.decision,
      r.verdict.decision === "deny" ? "GATE SEALED" : r.verdict.decision === "ask" ? "GATE HELD" : "GATE OPEN",
      `${r.verdict.rule} · risk ${r.verdict.risk}/100`);
  });
}

function initJudgePath() {
  for (const btn of document.querySelectorAll("[data-jump]")) {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.jump);
      target.scrollIntoView({ behavior: "smooth", block: "start" });
      if (btn.dataset.jump === "theatre" && shown === 0) $("btn-play").click();
      if (btn.dataset.jump === "benchmark") runBench(true);
    });
  }
  $("btn-copy-policy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(describePolicy(policy).join("\n"));
      $("copy-status").textContent = "Policy text copied.";
    } catch {
      $("copy-status").innerHTML = '<span class="error">Copy was blocked by the browser. Select the policy text and copy it manually.</span>';
    }
  });
}

initTheatre();
initPolicy();
renderPolicyText();
initJudgePath();
initBenchmark();
initCustom();
