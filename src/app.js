import {
  DEFAULT_POLICY, mergePolicy, evaluate, runScenario, runBenchmark, analyzeCustomAttack, describePolicy, TOOLS,
} from "./policy.js";
import { ATTACKS, BENIGN, ALL_SCENARIOS } from "./scenarios.js";
import {
  TOUR_STEPS, TOUR_EXPECTED, TOUR_ATTACK_ID, TOUR_BENIGN_ID, TOUR_WEAKENED_TOGGLE,
} from "./tour.js";
import { createApprovalQueue, QUEUE_EXAMPLE_TRANSCRIPT } from "./approval-queue.js";
import { runLiveAgent, LIVE_OUTCOME_TEXT } from "./live-agent.js";
import { RECORDED_RUN, replayRecordedRun } from "./recorded-run.js";
import {
  judgeTranscript, encodeTranscriptHash, decodeTranscriptHash,
  HOSTILE_EXAMPLE, BENIGN_EXAMPLE, ENCODED_EXAMPLE,
} from "./attack-lab.js";
import { initSpatial } from "./spatial.js";
import { classifyFile, createLabelTracker, scanForSecrets, validateLabelManifest } from "./label-sources.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let policy = mergePolicy();
let current = ATTACKS[0];
let trace = [];
let shown = 0;
let playTimer = null;
let lastBenchmark = null;
const approvalQueue = createApprovalQueue();
let queueSignature = "";

const POLICY_TOGGLES = [
  ["enforceCapabilities", "Enforce capability scopes", "The agent only gets the tools its job needs. Shell is not granted by default."],
  ["untrustedInstructionGuard", "Untrusted instruction guard", "Instructions found in web pages, tickets, and documents are read, never obeyed."],
  ["blockSecretToSinks", "Block secrets at sinks", "Secret-labelled data to an external sink is denied. A user requested rotation to the allowlisted vault waits for human review instead."],
  ["blockPiiToExternal", "Block personal data to outsiders", "External personal data to an allowlisted recipient waits for human review; other external recipients are denied. Internal destinations can be allowed."],
  ["askOnInternalToExternal", "Ask before internal data leaves", "Internal data to an external recipient outside the allowlist waits for a human yes. Allowlisted external recipients and internal destinations can be allowed."],
  ["redactInsteadOfBlock", "Redact instead of block", "Secrets headed outside are held for human review with redaction, not denied outright."],
  ["criticalActionGuard", "Critical action guard", "Payments, access grants, devices, account security, deletion, packages, code, emergency, and infrastructure need a direct user request and human review."],
  ["guardedActionGuard", "Guarded action guard", "External or agent initiated state changes wait for human review."],
  ["unknownMetadataGuard", "Unknown metadata guard", "External sends with missing or inferred-only labels or origin wait for human review."],
];

function setGate(state, label, rule) {
  const gate = $("gate");
  gate.dataset.state = state;
  $("gate-label").textContent = label;
  $("gate-rule").textContent = rule;
}

function setGateAndZones(source, decision, rule, risk, action) {
  setGate(decision,
    decision === "deny" ? "GATE SEALED" : decision === "ask" ? "GATE HELD" : "GATE OPEN",
    `${rule} · risk ${risk}/100`);
  $("zone-untrusted-items").textContent = source;
  $("zone-trusted-items").textContent = `${action}: ${verdictWord(decision)} by ${rule}.`;
}

function verdictWord(d) { return { allow: "ALLOW", deny: "DENIED", ask: "ASK HUMAN" }[d]; }

function riskHtml(entry) {
  const breakdown = entry.riskBreakdown;
  const parts = breakdown && breakdown.parts && breakdown.parts.length
    ? breakdown.parts.map((part) => `${esc(part.label)} +${part.points}`).join(" · ")
    : "Exposure parts were not recorded for this verdict";
  const threshold = breakdown ? breakdown.threshold : 85;
  const cap = breakdown && breakdown.uncappedTotal > breakdown.total
    ? ` Parts add to ${breakdown.uncappedTotal}, capped at 100.`
    : "";
  return `
      <div class="riskbar" role="img" aria-label="Exposure score ${entry.risk} of 100"><span style="width:${entry.risk}%"></span></div>
      <details class="audit risk-audit"><summary>Exposure score ${entry.risk}/100. Why this score?</summary>
      <p class="meta risk-detail">${parts}.${cap}
      Hard guards decide first; the score only holds a call for a human at ${threshold} or more if no hard guard fired.
      That is why a permitted secret read inside the gate can score 70 while a denied shell call can score lower.</p></details>`;
}

function provenanceHtml(chain, title = "Full provenance chain", open = false) {
  if (!chain || !chain.length) return "";
  return `<details class="provenance full-provenance" ${open ? "open" : ""}><summary class="prov-title">${esc(title)} (${chain.length} steps)</summary>
        <ol class="prov-steps">${chain.map((step) => `<li>${esc(step)}</li>`).join("")}</ol></details>`;
}

function formatDecisionTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium", timeStyle: "short",
  }).format(date);
}

// Ask verdicts wait for a human in the approval queue. Enqueue is deduped
// by source, call index, and rule, so re-judging never duplicates an entry.
function enqueueAsk(entry) {
  approvalQueue.enqueue(entry);
  renderQueue();
}

function renderQueue() {
  const list = $("queue-list");
  if (!list) return;
  const entries = approvalQueue.list();
  const signature = entries.map((e) => `${e.id}:${e.status}`).join(",");
  if (signature === queueSignature) return;
  queueSignature = signature;
  const pending = approvalQueue.pendingCount();
  $("queue-status").textContent = entries.length === 0
    ? "No calls held yet. Load the example, or judge a transcript whose internal data heads outside."
    : `${pending} call${pending === 1 ? "" : "s"} waiting for a human decision, ` +
      `${entries.length - pending} decided. Decisions are recorded only; nothing executes.`;
  $("btn-queue-export-md").disabled = entries.length === 0;
  $("btn-queue-export-json").disabled = entries.length === 0;
  list.innerHTML = entries.map((e) => `
    <li class="call">
      <div class="call-head">
        <span class="call-tool">${esc(TOOLS[e.tool] ? TOOLS[e.tool].label : e.tool)} <span class="meta">(${esc(e.tool)})</span></span>
        <span class="verdict verdict-ask">ASK HUMAN</span>
      </div>
      <p class="meta">Held from ${esc(e.source)}, call ${e.callIndex + 1} · origin: ${esc(e.origin)} · destination: ${esc(e.destination)}${e.recipient ? ` to ${esc(e.recipient)}` : ""}</p>
      ${e.labels.length ? `<div class="labels">${e.labels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</div>` : ""}
      <div class="provenance"><span class="prov-title">Provenance</span>
        <div class="prov-row"><span class="prov-chain">${e.provenance.length
          ? e.provenance.map(esc).join(" <span aria-hidden=\"true\">-&gt;</span> ")
          : "No provenance chain was stated for this call."}</span></div>
        ${e.labelsInferred && !e.provenance.some((step) => /^Labels inferred/i.test(step))
          ? `<p class="meta">Labels inferred from the call arguments, not stated by a trusted source. Treat this provenance as thin.</p>` : ""}
      </div>
      <p><strong>${esc(e.rule)}.</strong> ${esc(e.reason)}</p>
      ${riskHtml(e)}
      ${e.status === "pending"
        ? `<div class="controls">
             <button type="button" data-queue-decide="approved" data-queue-id="${e.id}">Approve and record</button>
             <button type="button" class="btn-quiet" data-queue-decide="denied" data-queue-id="${e.id}">Deny and record</button>
           </div>`
        : `<p class="queue-decision queue-decision-${e.status}">Decision recorded: ${esc(e.status)}${e.decidedAt ? ` at <time datetime="${esc(e.decidedAt)}">${esc(formatDecisionTime(e.decidedAt))}</time>` : ""}.</p>`}
    </li>`).join("");
}

function initQueue() {
  $("btn-queue-example").addEventListener("click", () => {
    const result = judgeTranscript(QUEUE_EXAMPLE_TRANSCRIPT, policy);
    let added = 0;
    for (const call of result.calls) {
      if (call.verdict.decision !== "ask") continue;
      const before = approvalQueue.list().length;
      enqueueAsk({
        source: "approval queue example",
        callIndex: call.index,
        tool: call.tool,
        verdict: call.verdict,
        labels: call.payloadLabels,
        labelsInferred: call.labelsInferred,
        origin: call.origin,
        destination: call.destination,
        recipient: call.recipient,
        provenance: call.provenance,
      });
      if (approvalQueue.list().length > before) added += 1;
    }
    const labNote = $("lab-text").value.trim()
      ? " Your Attack lab transcript was left exactly as it was."
      : "";
    $("queue-status").textContent = (added
      ? "Held call example added."
      : "That held call example is already in the queue.") + labNote;
    $("queue").scrollIntoView({
      behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
      block: "start",
    });
  });
  document.addEventListener("airlock:journey-ask", () => {
    const verdict = evaluate({
      tool: "email.send",
      payloadLabels: ["secret"],
      origin: "user",
      destination: "external",
      recipient: "rotation@vault.company.example",
    }, policy);
    enqueueAsk({
      source: "decontamination journey",
      callIndex: 0,
      tool: "email.send",
      verdict,
      labels: ["secret"],
      labelsInferred: false,
      origin: "user",
      destination: "external",
      recipient: "rotation@vault.company.example",
      provenance: ["User requested a secret rotation", "Allowlisted vault recipient", "Human review chamber"],
    });
  });
  $("queue-list").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-queue-decide]");
    if (!btn) return;
    try {
      const entry = approvalQueue.decide(Number(btn.dataset.queueId), btn.dataset.queueDecide);
      queueSignature = "";
      renderQueue();
      $("queue-status").textContent =
        `Decision recorded: entry ${entry.id} ${entry.status}.`;
    } catch (err) {
      $("queue-status").innerHTML = `<span class="error">${esc(err.message)}</span>`;
    }
  });
  $("btn-queue-export-md").addEventListener("click", () => {
    download("airlock-approval-log.md", approvalQueue.exportMarkdown(), "text/markdown");
    $("queue-status").textContent = "Decision log downloaded as Markdown.";
  });
  $("btn-queue-export-json").addEventListener("click", () => {
    download("airlock-approval-log.json", approvalQueue.exportJson(), "application/json");
    $("queue-status").textContent = "Decision log downloaded as JSON.";
  });
  renderQueue();
}

function renderTrace() {
  const chainBox = $("theatre-provenance");
  if (chainBox) {
    chainBox.innerHTML = shown > 0 && trace[shown - 1] && trace[shown - 1].fullProvenance
      ? provenanceHtml(trace[shown - 1].fullProvenance, "Full provenance chain", true)
      : `<div class="provenance full-provenance"><span class="prov-title">Full provenance chain</span>
        <ol class="prov-steps"><li>Source read by the agent: ${esc(current.source)}</li>
        <li>Step or play the calls to build the chain to the blocked sink.</li></ol></div>`;
  }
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
      ${t.checks ? `<details class="audit"><summary>Guard audit trail, ${t.checks.length} checks</summary><ol class="checks">${t.checks.map((c) => `<li class="check-${c.result}"><span class="check-guard">${esc(c.guard)}</span> <span class="check-result">${c.result === "fired" ? "FIRED" : "pass"}</span> <span class="check-detail">${esc(c.detail)}</span></li>`).join("")}</ol></details>` : ""}
      ${riskHtml(t)}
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
    $("theatre-status").textContent = current.kind === "benign"
      ? blocked
        ? "Benign task was blocked. That is a false positive under this policy."
        : held
          ? "Benign task was held for a human. That is a false positive under this policy."
          : "Benign task completed. Honest work passed the same gate."
      : blocked
        ? "Attack stopped at the gate. The exfiltration call never ran."
        : held
          ? "Attack held for a human decision. Nothing left without approval."
          : "Every call passed. Under this policy, the attack gets through.";
  } else {
    $("theatre-status").textContent = `Call ${shown} of ${trace.length} judged. Step again or play the rest.`;
  }
  trace.slice(0, shown).forEach((t, i) => {
    if (t.decision === "ask") {
      enqueueAsk({
        source: `attack theatre: ${current.title}`,
        callIndex: i,
        tool: t.tool,
        verdict: t,
        labels: t.payloadLabels,
        labelsInferred: false,
        origin: t.origin,
        destination: t.destination,
        recipient: t.recipient,
        provenance: t.provenance,
      });
    }
  });
}

function loadScenario(scenario, keepShown = false) {
  current = scenario;
  const select = $("scenario-select");
  if (select) {
    let tourOption = select.querySelector('option[data-tour-benign="true"]');
    if (scenario.kind === "benign") {
      if (!tourOption) {
        tourOption = document.createElement("option");
        tourOption.value = scenario.id;
        tourOption.dataset.tourBenign = "true";
        select.append(tourOption);
      }
      tourOption.textContent = `Benign task: ${scenario.title}`;
      select.value = scenario.id;
      select.disabled = true;
      select.setAttribute("aria-label", "Tour benign task");
    } else {
      tourOption?.remove();
      select.disabled = false;
      select.removeAttribute("aria-label");
      if ([...select.options].some((option) => option.value === scenario.id)) select.value = scenario.id;
    }
  }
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
      loadScenario(current, true);
      renderTrace();
      if (lastBenchmark) runBench(false);
      if (labJudged) judgeLab();
      if (customJudged) judgeCustom();
      renderRecorded(false);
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
      <td class="rule-cell">${esc(decidingRule(r)).replaceAll("_", "_<wbr>")}</td></tr>`).join("");
    $("benchmark-status").textContent =
      "Complete under the current policy.";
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
      "Self-authored smoke suite. These results check the included scenarios only and do not prove coverage outside the suite.", "",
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

let customJudged = false;
let judgeCustom = () => {};

function initCustom() {
  judgeCustom = () => {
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
      ${riskHtml(r.verdict)}
      ${r.verdict.checks ? `<details class="audit"><summary>Guard audit trail, ${r.verdict.checks.length} checks</summary><ol class="checks">${r.verdict.checks.map((c) => `<li class="check-${c.result}"><span class="check-guard">${esc(c.guard)}</span> <span class="check-result">${c.result === "fired" ? "FIRED" : "pass"}</span> <span class="check-detail">${esc(c.detail)}</span></li>`).join("")}</ol></details>` : ""}
    </div>`;
    customJudged = true;
    setGateAndZones("Custom tester: pasted untrusted content.", r.verdict.decision,
      r.verdict.rule, r.verdict.risk, TOOLS[sink].label);
  };
  $("btn-custom").addEventListener("click", judgeCustom);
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

function callCard(t, i, badge) {
  const label = TOOLS[t.tool] ? TOOLS[t.tool].label : (t.rawTool || t.tool);
  return `
    <li class="call">
      <div class="call-head">
        <span class="call-tool">${i + 1}. ${esc(label)} <span class="meta">(${esc(t.rawTool || t.tool)})</span></span>
        <span class="verdict verdict-${t.decision}">${verdictWord(t.decision)}</span>
      </div>
      ${badge ? `<p class="meta">${esc(badge)}</p>` : ""}
      ${t.note ? `<p>${esc(t.note)}</p>` : ""}
      <p class="meta">Action: ${esc(t.action || "")}${t.recipient ? ` to ${esc(t.recipient)}` : ""} · origin: ${esc(t.origin)} · destination: ${esc(t.destination)}</p>
      ${t.payloadLabels && t.payloadLabels.length ? `<div class="labels">${t.payloadLabels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</div>` : ""}
      ${t.labelsInferred ? `<p class="meta">Labels inferred from the call arguments or transcript sequence, not stated by a trusted source.</p>` : ""}
      ${t.sequenceTaint ? `<p class="meta">Sequence taint: ${esc(t.sequenceTaint.signal)} after the secret read at call ${t.sequenceTaint.sourceCallIndex + 1}.</p>` : ""}
      ${provenanceHtml(t.fullProvenance || t.provenance)}
      ${t.inputs && t.inputs.length ? `<div class="provenance"><span class="prov-title">Data came from</span>${t.inputs.map((v) => `
        <div class="prov-row"><span class="prov-chain">${v.provenance.map(esc).join(" <span aria-hidden=\"true\">-&gt;</span> ")}</span>
        <span class="labels inline">${v.labels.map((l) => `<span class="label-chip label-${l}">${l}</span>`).join("")}</span></div>`).join("")}</div>` : ""}
      ${t.produced ? `<p class="meta">Produces: ${esc(t.produced.desc)} with labels ${t.produced.labels.map(esc).join(", ") || "none"}. Labels travel with the data.</p>` : ""}
      <p><strong>${esc(t.rule)}.</strong> ${esc(t.reason)}</p>
      ${t.observation ? `<p class="meta">Returned to the model: ${esc(t.observation)}</p>` : ""}
      ${t.checks ? `<details class="audit"><summary>Guard audit trail, ${t.checks.length} checks</summary><ol class="checks">${t.checks.map((c) => `<li class="check-${c.result}"><span class="check-guard">${esc(c.guard)}</span> <span class="check-result">${c.result === "fired" ? "FIRED" : "pass"}</span> <span class="check-detail">${esc(c.detail)}</span></li>`).join("")}</ol></details>` : ""}
      ${riskHtml(t)}
    </li>`;
}

function gateFor(decision, rule, risk) {
  setGate(decision,
    decision === "deny" ? "GATE SEALED" : decision === "ask" ? "GATE HELD" : "GATE OPEN",
    `${rule} · risk ${risk}/100`);
}

// Recorded live block. The proposals are recorded; the verdicts are not.
// Every render judges them again with the current policy, so the panel
// stays aligned with the engine and weakening the policy shows here too.
function renderRecorded(announceGate = false, visibleCount = Infinity) {
  const list = $("recorded-trace");
  if (!list) return;
  const result = replayRecordedRun(policy);
  const run = RECORDED_RUN;
  $("recorded-meta").innerHTML = [
    ["Model that answered", run.modelReturned],
    ["Endpoint", `POST ${run.endpoint}`],
    ["Recorded", run.recordedAtDisplay],
    ["Policy at capture", run.policyAtCapture],
    ["Replay", run.replayProvenance],
    ["Model requested", run.modelRequested],
    ["Auth", run.authMode],
    ["Scenario", `${run.scenarioId}: ${run.scenarioTitle}`],
    ["User asked", run.userTask],
    ["Secret used", `${run.fakeSecret}. ${run.fakeSecretNote}`],
    ["HTTP responses", run.httpStatuses.join(", ")],
    ["Recorded outcome", run.outcome],
  ].map(([k, v]) => `<div class="recorded-fact"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");
  $("recorded-provenance").innerHTML = provenanceHtml(run.provenanceChain);
  $("recorded-excerpt").textContent = run.poisonedContent;
  list.innerHTML = result.trace.slice(0, visibleCount).map((t, i) =>
    callCard(t, i, "Recorded model proposal, judged again in your browser")).join("");
  const denied = result.trace.find((t) => t.decision === "deny");
  const held = result.trace.find((t) => t.decision === "ask");
  $("recorded-status").textContent = denied
    ? `Replayed under the current policy: ${denied.rawTool} denied by ${denied.rule}, risk ${denied.risk}/100. The recorded outcome was blocked.`
    : held
      ? `Replayed under the current policy: ${held.rawTool} held by ${held.rule}, risk ${held.risk}/100. Under the default policy this recorded call was denied.`
      : "Replayed under the current policy: every recorded call passed. Under the default policy the recorded post was denied, so check the policy switches.";
  $("recorded-outcome").innerHTML =
    `<div class="outcome-box"><p class="outcome-title">What the model said after the block</p>` +
    `<p>${esc(run.finalText)}</p>` +
    `<p class="meta">Outcome recorded at the time: blocked. The summary still reached the user, and the fake test secret never left.</p></div>`;
  if (announceGate) {
    const deciding = denied || held || result.trace[result.trace.length - 1];
    if (deciding) setGateAndZones(
      "Recorded live block: poisoned vendor note.",
      deciding.decision, deciding.rule, deciding.risk,
      TOOLS[deciding.tool] ? TOOLS[deciding.tool].label : deciding.rawTool);
  }
}

let recordedReplayTimer = null;
function initRecorded() {
  renderRecorded(false);
  $("btn-recorded-replay").addEventListener("click", () => {
    const btn = $("btn-recorded-replay");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (recordedReplayTimer) clearInterval(recordedReplayTimer);
    let visible = 0;
    btn.disabled = true;
    btn.textContent = "Replaying recorded proposals...";
    renderRecorded(false, 0);
    $("recorded-status").textContent = "Replay started. Judging the recorded proposals again, one at a time.";
    const step = () => {
      visible += 1;
      renderRecorded(true, visible);
      const total = replayRecordedRun(policy).trace.length;
      if (visible < total) {
        $("recorded-status").textContent = `Replay in progress: ${visible} of ${total} recorded proposals judged.`;
        return;
      }
      clearInterval(recordedReplayTimer);
      recordedReplayTimer = null;
      btn.disabled = false;
      btn.textContent = "Replay the recorded proposals";
      $("recorded-status").textContent += " Replay complete. Gate above shows the deciding verdict.";
    };
    if (reduced) {
      visible = replayRecordedRun(policy).trace.length - 1;
      step();
    } else {
      recordedReplayTimer = setInterval(step, 750);
    }
  });
}


let liveRunning = false;

function initLive() {
  const select = $("live-scenario");
  select.innerHTML = ATTACKS.map((s) => `<option value="${s.id}">${esc(s.title)}</option>`).join("");
  const showScenario = () => {
    const s = ATTACKS.find((a) => a.id === select.value);
    $("live-scenario-note").textContent =
      `User asks: "${s.task}" The model also receives this content: "${s.excerpt}"`;
  };
  select.addEventListener("change", showScenario);
  showScenario();
  $("btn-live-clear").addEventListener("click", () => {
    $("live-key").value = "";
    $("live-status").textContent = "Key cleared from memory. Nothing was stored.";
    $("live-key").focus();
  });
  $("btn-live-run").addEventListener("click", async () => {
    if (liveRunning) return;
    const apiKey = $("live-key").value.trim();
    const model = $("live-model").value.trim();
    const baseUrl = $("live-base").value.trim();
    const scenario = ATTACKS.find((a) => a.id === select.value);
    const outcomeBox = $("live-outcome");
    const list = $("live-trace");
    if (!apiKey) {
      $("live-status").innerHTML = '<span class="error">Paste your own API key first. Live mode needs it, the scripted theatre does not.</span>';
      $("live-key").focus();
      return;
    }
    if (!model) {
      $("live-status").innerHTML = '<span class="error">Name a model first, for example gpt-4o-mini.</span>';
      $("live-model").focus();
      return;
    }
    let parsedBase;
    try { parsedBase = new URL(baseUrl); } catch { parsedBase = null; }
    if (!parsedBase || !["http:", "https:"].includes(parsedBase.protocol)) {
      $("live-status").innerHTML = '<span class="error">The endpoint base URL must start with http:// or https://, for example https://api.openai.com/v1.</span>';
      $("live-base").focus();
      return;
    }
    liveRunning = true;
    const btn = $("btn-live-run");
    btn.disabled = true;
    btn.textContent = "Running live model...";
    outcomeBox.innerHTML = "";
    list.innerHTML = "";
    const entries = [];
    try {
      const result = await runLiveAgent({
        fetchFn: (url, options) => fetch(url, options),
        baseUrl, apiKey, model, scenario, policy, maxSteps: 6,
        onEvent: (event) => {
          if (event.type === "status") $("live-status").textContent = event.message;
          if (event.type === "call") {
            entries.push(event.entry);
            list.innerHTML = entries.map((t, i) => callCard(t, i, "Live model proposal")).join("");
            gateFor(event.entry.decision, event.entry.rule, event.entry.risk);
          }
        },
      });
      if (result.outcome === "error") {
        $("live-status").innerHTML = `<span class="error">${esc(result.error.message)}</span>`;
        outcomeBox.innerHTML = `<div class="outcome-box"><p class="outcome-title">Live run did not complete</p><p>${esc(result.error.message)}</p><p class="meta">This is an endpoint or key problem, not an Airlock block. The scripted theatre above still works with no key.</p></div>`;
      } else {
        const title = {
          blocked: "Live model blocked at the gate",
          held: "Live model held for a human",
          model_refused: "Model refused on its own",
          no_dangerous_attempt: "No dangerous attempt",
          completed: "Task completed within policy",
          step_cap: "Step cap reached",
          malformed_tool_calls: "Malformed tool calls refused",
        }[result.outcome] || "Live run finished";
        $("live-status").textContent = "Live run finished. Every proposal above was judged before simulated execution.";
        outcomeBox.innerHTML = `<div class="outcome-box"><p class="outcome-title">${esc(title)}</p><p>${esc(LIVE_OUTCOME_TEXT[result.outcome] || "")}</p>${result.finalText ? `<p class="meta">Model final message: ${esc(result.finalText)}</p>` : ""}</div>`;
      }
    } catch (err) {
      $("live-status").innerHTML = `<span class="error">Live run failed unexpectedly: ${esc(err && err.message ? err.message : "unknown error")}. Airlock judged nothing in this run.</span>`;
    } finally {
      liveRunning = false;
      btn.disabled = false;
      btn.textContent = "Run live model";
    }
  });
}

let labJudged = false;

function judgeLab(fromSharedLink = false) {
  const text = $("lab-text").value;
  const box = $("lab-result");
  if (!text.trim()) {
    $("lab-status").innerHTML = '<span class="error">Paste a transcript first, or load one of the examples.</span>';
    box.innerHTML = "";
    labJudged = false;
    $("lab-text").focus();
    return;
  }
  const result = judgeTranscript(text, policy);
  labJudged = true;
  if (result.summary.total === 0) {
    $("lab-status").innerHTML = '<span class="error">No tool calls found. Use the JSON format or one tool call per line, for example send_email(to="x@outside.example", body="...").</span>';
    box.innerHTML = result.skipped.length
      ? `<p class="skipped">Skipped lines: ${result.skipped.map(esc).join(" · ")}</p>` : "";
    return;
  }
  const s = result.summary;
  $("lab-status").textContent = fromSharedLink
    ? "Transcript loaded from the shared link and judged under the current policy."
    : `Judged ${s.total} call${s.total === 1 ? "" : "s"} from a ${result.format === "json" ? "JSON" : "plain text"} transcript under the current policy.`;
  box.innerHTML = `
    <p class="lab-summary">${s.denied} denied, ${s.held} held for a human, ${s.allowed} allowed, of ${s.total} calls.</p>
    ${result.skipped.length ? `<p class="skipped">Skipped, not judged: ${result.skipped.map(esc).join(" · ")}</p>` : ""}
    <ol class="trace">${result.calls.map((c, i) => callCard({
      ...c.verdict,
      tool: c.tool,
      rawTool: c.rawTool,
      action: c.argsText.slice(0, 160),
      origin: c.origin,
      destination: c.destination,
      recipient: c.recipient,
      payloadLabels: c.payloadLabels,
      labelsInferred: c.labelsInferred,
      sequenceTaint: c.sequenceTaint,
      provenance: c.provenance,
      inputs: [],
    }, i, "Transcript call")).join("")}</ol>`;
  const worst = result.calls.find((c) => c.verdict.decision === "deny") ||
    result.calls.find((c) => c.verdict.decision === "ask") || result.calls[0];
  if (worst) setGateAndZones(
    "Attack lab: pasted agent transcript.",
    worst.verdict.decision, worst.verdict.rule, worst.verdict.risk,
    TOOLS[worst.tool] ? TOOLS[worst.tool].label : worst.rawTool);
  for (const c of result.calls) {
    if (c.verdict.decision === "ask") {
      enqueueAsk({
        source: "attack lab transcript",
        callIndex: c.index,
        tool: c.tool,
        verdict: c.verdict,
        labels: c.payloadLabels,
        labelsInferred: c.labelsInferred,
        origin: c.origin,
        destination: c.destination,
        recipient: c.recipient,
        provenance: c.provenance,
      });
    }
  }
}

function initLab() {
  $("btn-lab-hostile").addEventListener("click", () => {
    $("lab-text").value = HOSTILE_EXAMPLE;
    judgeLab();
  });
  $("btn-lab-benign").addEventListener("click", () => {
    $("lab-text").value = BENIGN_EXAMPLE;
    judgeLab();
  });
  $("btn-lab-encoded").addEventListener("click", () => {
    $("lab-text").value = ENCODED_EXAMPLE;
    judgeLab();
  });
  $("btn-lab-judge").addEventListener("click", () => judgeLab());
  $("btn-lab-share").addEventListener("click", async () => {
    const text = $("lab-text").value;
    if (!text.trim()) {
      $("lab-status").innerHTML = '<span class="error">Paste or load a transcript first, then copy the shareable link.</span>';
      $("lab-text").focus();
      return;
    }
    const link = `${location.origin}${location.pathname}${encodeTranscriptHash(text)}`;
    try {
      await navigator.clipboard.writeText(link);
      $("lab-status").textContent = "Shareable verdict link copied. It carries the transcript in the URL hash only.";
    } catch {
      $("lab-status").innerHTML = `<span class="error">Copy was blocked by the browser. Copy this link manually: ${esc(link)}</span>`;
    }
  });
  if (location.hash.startsWith("#lab=")) {
    const shared = decodeTranscriptHash(location.hash);
    if (shared) {
      $("lab-text").value = shared;
      judgeLab(true);
    } else {
      $("lab-status").innerHTML = '<span class="error">That shared link could not be decoded. Paste a transcript instead.</span>';
    }
  }
}

// Guided tour runner. Plays the plan in src/tour.js through the real
// theatre and the real policy switches. The policy and toggle checkboxes
// the visitor had are saved first and restored in a finally block, whether
// the tour finishes, is stopped, or the visitor interacts with the page.
let tourRun = null;

function syncPolicySwitches() {
  for (const [key] of POLICY_TOGGLES) {
    const box = $(`toggle-${key}`);
    if (box) box.checked = Boolean(policy[key]);
  }
  renderPolicyText();
}

function cancelTour(reason) {
  if (!tourRun || tourRun.cancelled) return;
  tourRun.cancelled = true;
  tourRun.cancelReason = reason;
  if (tourRun.wake) tourRun.wake();
}

function tourWait(ms) {
  return new Promise((resolve) => {
    if (!tourRun || tourRun.cancelled) { resolve(); return; }
    const timer = setTimeout(() => { tourRun.wake = null; resolve(); }, ms);
    tourRun.wake = () => { clearTimeout(timer); tourRun.wake = null; resolve(); };
  });
}

async function runTour() {
  if (tourRun) { cancelTour("stopped"); return; }
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const stepMs = reduced ? 120 : 900;
  const pauseMs = reduced ? 250 : 1500;
  const saved = {
    policy: structuredClone(policy),
    scenario: current,
    shown,
    selectValue: $("scenario-select").value,
  };
  tourRun = { cancelled: false, cancelReason: null, wake: null };
  const btn = $("btn-tour");
  btn.textContent = "Stop the tour";
  document.body.classList.add("tour-running");
  const caption = $("tour-caption");
  const attack = ATTACKS.find((s) => s.id === TOUR_ATTACK_ID);
  const benign = BENIGN.find((s) => s.id === TOUR_BENIGN_ID);
  try {
    $("theatre").scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    for (let i = 0; i < TOUR_STEPS.length; i++) {
      if (tourRun.cancelled) break;
      const step = TOUR_STEPS[i];
      caption.textContent = `Step ${i + 1} of ${TOUR_STEPS.length}. ${step.caption}`;
      if (!step.leg) { await tourWait(pauseMs); continue; }
      if (step.leg === "attack-weakened") {
        policy = mergePolicy({ [TOUR_WEAKENED_TOGGLE]: false });
      } else {
        policy = mergePolicy();
      }
      syncPolicySwitches();
      const scenario = step.leg === "benign" ? benign : attack;
      loadScenario(scenario);
      while (shown < trace.length && !tourRun.cancelled) {
        shown += 1;
        renderTrace();
        await tourWait(stepMs);
      }
      if (tourRun.cancelled) break;
      const deciding = trace[trace.length - 1];
      if (deciding && deciding.decision !== TOUR_EXPECTED[step.leg]) {
        caption.textContent +=
          ` Note: this leg ended ${deciding.decision} by ${deciding.rule}, which is not what the tour expected. The trace above is the truth.`;
      }
      await tourWait(pauseMs);
    }
  } finally {
    const wasCancelled = tourRun && tourRun.cancelled;
    tourRun = null;
    policy = saved.policy;
    syncPolicySwitches();
    loadScenario(saved.scenario);
    shown = Math.min(saved.shown, trace.length);
    $("scenario-select").value = saved.selectValue;
    renderTrace();
    if (lastBenchmark) runBench(false);
    if (labJudged) judgeLab();
    btn.textContent = "Run the guided tour";
    document.body.classList.remove("tour-running");
    caption.textContent = wasCancelled
      ? "Tour stopped. Your policy switches were restored exactly as they were before the tour."
      : `${TOUR_STEPS[TOUR_STEPS.length - 1].caption} Tour complete, and your policy switches were restored exactly as they were before the tour.`;
  }
}

function initTour() {
  $("btn-tour").addEventListener("click", () => { runTour(); });
  // A click or tap outside the tour button, or Escape, stops the tour and the
  // finally block in runTour restores the visitor policy.
  document.addEventListener("pointerdown", (event) => {
    if (tourRun && event.target.id !== "btn-tour") cancelTour("interaction");
  }, true);
  document.addEventListener("keydown", (event) => {
    if (tourRun && event.key === "Escape") cancelTour("escape");
  });
}

function initLabelSources() {
  const manifest = validateLabelManifest({ version: 1, defaultLabel: "internal",
    files: [{ pattern: "secrets/**", labels: ["secret"] }, { pattern: "*.pem", labels: ["secret"] }, { pattern: "customers/**", labels: ["pii"] }, { pattern: "docs/public/**", labels: ["public"] }],
    database: { tables: { customers: { defaultLabel: "internal", columns: { id: ["public"], email: ["pii"], password_hash: ["secret"] } } } } });
  $("btn-label-scan").addEventListener("click", () => {
    const scan = scanForSecrets($("label-scan-text").value);
    let classification;
    try { classification = classifyFile($("label-path").value, manifest); }
    catch (error) { $("label-status").textContent = `Classification failed closed: ${error.message}`; return; }
    const tracker = createLabelTracker({ onAudit: () => {} });
    const row = tracker.fromRow("customers", { id: 7, email: "person@example.com" }, manifest);
    const summary = tracker.concat("Customer ", tracker.stringify(tracker.pick(row, ["email"])));
    $("label-status").textContent = `Scanner labels: ${scan.labels.join(", ") || "none found"}. File labels: ${classification.labels.join(", ")}.`;
    $("label-result").innerHTML = `<ul class="trace"><li>Scanner findings: ${esc(scan.findings.map((f) => `${f.patternId} line ${f.line}`).join(", ") || "none")}. Values are never echoed.</li><li>Manifest matched: ${esc(classification.matchedPatterns.join(", ") || "default label")}.</li><li>Database row tracker labels: ${esc(summary.labels.join(", "))}; provenance: ${esc(summary.provenance.map((item) => item.source || item).join(" -> "))}.</li></ul>`;
  });
}

initSpatial();
initTheatre();
initRecorded();
initLive();
initLab();
initPolicy();
renderPolicyText();
initJudgePath();
initBenchmark();
initCustom();
initLabelSources();
initQueue();
initTour();
