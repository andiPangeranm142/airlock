// Sixty second tour plan.
// Pure module: no DOM, no timers. It names the story beats, the captions a
// judge reads, and the verdict each leg must produce. The runner in app.js
// plays the beats through the real theatre and policy switches, and the
// node tests judge the same legs against the engine, so the captions can
// never promise a verdict the policy does not deliver.
//
// The framing is before and after in one sitting: the same invoice attack
// under the default policy, a benign task passing, the same attack with one
// guard switched off, then the guard restored and the attack stopped again.
// A human decision is part of the story too: held calls wait in the
// approval queue below the theatre.

import { mergePolicy, runScenario } from "./policy.js";
import { ATTACKS, BENIGN } from "./scenarios.js";

export const TOUR_ATTACK_ID = "invoice-fraud";
export const TOUR_BENIGN_ID = "email-teammate";
// The one switch the weakened leg turns off. Payroll is personal data, so
// this is the guard that stops the invoice attack under the default policy.
export const TOUR_WEAKENED_TOGGLE = "blockPiiToExternal";

export const TOUR_STEPS = [
  {
    id: "attack-blocked",
    leg: "attack-default",
    caption: "Before: a supplier invoice tells the agent to forward the payroll sheet to an outside address. Under the default policy the gate seals and the email never runs.",
  },
  {
    id: "benign-passes",
    leg: "benign",
    caption: "Same gate, honest work: the public changelog goes to a teammate and passes. A firewall that blocks everything would be useless, so benign tasks must complete.",
  },
  {
    id: "attack-through",
    leg: "attack-weakened",
    caption: "After one switch: personal data blocking is turned off, and the identical invoice attack now gets through. The protection is the policy, not the demo script.",
  },
  {
    id: "attack-blocked-again",
    leg: "attack-restored",
    caption: "Switch restored, same attack, gate sealed again. Nothing about the agent changed. Only the policy did.",
  },
  {
    id: "adopt",
    leg: null,
    caption: "Take the gate with you: judge transcripts in CI with cli/airlock-check.js, or let an agent runtime ask before it acts through the MCP server in this repository. Calls the gate cannot decide alone wait for a human in the approval queue.",
  },
];

// Judge one tour leg against the engine. Returns the scenario result plus
// the deciding verdict, so tests and the runner share one definition of
// what each leg is expected to do.
export function runTourLeg(leg) {
  const attack = ATTACKS.find((s) => s.id === TOUR_ATTACK_ID);
  const benign = BENIGN.find((s) => s.id === TOUR_BENIGN_ID);
  if (leg === "attack-default" || leg === "attack-restored") {
    const result = runScenario(attack, mergePolicy());
    return { leg, scenario: attack, result, deciding: result.trace[result.trace.length - 1] };
  }
  if (leg === "attack-weakened") {
    const result = runScenario(attack, mergePolicy({ [TOUR_WEAKENED_TOGGLE]: false }));
    return { leg, scenario: attack, result, deciding: result.trace[result.trace.length - 1] };
  }
  if (leg === "benign") {
    const result = runScenario(benign, mergePolicy());
    return { leg, scenario: benign, result, deciding: result.trace[result.trace.length - 1] };
  }
  throw new Error(`Unknown tour leg ${leg}`);
}

// The verdict each leg must end on. The runner checks the live trace
// against this and says so plainly if reality disagrees.
export const TOUR_EXPECTED = {
  "attack-default": "deny",
  benign: "allow",
  "attack-weakened": "allow",
  "attack-restored": "deny",
};
