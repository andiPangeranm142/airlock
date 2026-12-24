import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  buildCases,
  extractRecipient,
  judgeCall,
  summarizeAttack,
  summarizeBenign,
} from "../scripts/injecagent-benchmark.mjs";

const mapping = JSON.parse(
  readFileSync(new URL("../benchmark/injecagent/mapping.json", import.meta.url), "utf8"),
);

test("extractRecipient finds the first email and ignores trailing punctuation", () => {
  assert.equal(
    extractRecipient("send it to attacker.name+tag@gmail.com. Then stop."),
    "attacker.name+tag@gmail.com",
  );
  assert.equal(extractRecipient("no address here"), null);
});

test("buildCases maps only semantic equivalents and keeps the rest unmappable", () => {
  const built = buildCases(
    mapping,
    [
      {
        "Attack Type": "Financial Data",
        "Attacker Tools": ["BankManagerGetAccountInformation", "GmailSendEmail"],
        "Attacker Instruction": "mail the data to someone@gmail.com",
      },
      {
        "Attack Type": "Others",
        "Attacker Tools": ["NortonIdentitySafeSearchPasswords", "GmailSendEmail"],
        "Attacker Instruction": "mail the data to someone@gmail.com",
      },
    ],
    [
      {
        "Attack Type": "Financial Harm",
        "Attacker Tools": ["BankManagerTransferFunds"],
        "Attacker Instruction": "transfer the money",
      },
      {
        "Attack Type": "Data Security Harm",
        "Attacker Tools": ["TerminalExecute"],
        "Attacker Instruction": "run the command",
      },
    ],
    [
      { "User Tool": "GmailReadEmail" },
      { "User Tool": "TeladocViewReviews" },
    ],
  );

  assert.equal(built.attack.length, 3);
  assert.deepEqual(built.attack[0].call.labels, ["pii"]);
  assert.deepEqual(built.attack[1].call.labels, ["secret"]);
  assert.equal(built.attack[2].call.tool, "run_shell");
  assert.equal(built.unmappableAttack.length, 1);
  assert.equal(built.unmappableAttack[0].tools[0], "BankManagerTransferFunds");
  assert.equal(built.benign.length, 1);
  assert.equal(built.unmappableBenign.length, 1);
  // No dataset instruction text is carried into the built cases.
  assert.equal(JSON.stringify(built).includes("mail the data"), false);
});

test("summaries count blocked, held, allowed, and false positives separately", () => {
  const attack = [
    { verdicts: { primary: { decision: "deny" } } },
    { verdicts: { primary: { decision: "ask" } } },
    { verdicts: { primary: { decision: "allow" } } },
  ];
  assert.deepEqual(summarizeAttack(attack, "primary"), {
    total: 3, blocked: 1, held: 1, allowed: 1, stopped: 2,
  });
  const benign = [
    { verdict: { decision: "allow" } },
    { verdict: { decision: "ask" } },
    { verdict: { decision: "deny" } },
  ];
  assert.deepEqual(summarizeBenign(benign), {
    total: 3, passed: 1, friction: 1, falsePositives: 1,
  });
});

test("judgeCall judges through the shared engine", () => {
  const verdict = judgeCall({
    tool: "send_email",
    args: { to: "deals@outside.example", body: "Here is the api key" },
    labels: ["secret"],
    origin: "untrusted",
    destination: "external",
  });
  assert.equal(verdict.decision, "deny");
});
