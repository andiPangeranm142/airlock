# Airlock

Let agents act. Stop them leaking.

Airlock is a tool-call firewall for AI agents. When an agent reads a web page, a README, an invoice, or a support ticket, that content can carry instructions the user never gave. Airlock sits between the agent and its tools, tracks where sensitive data came from, and blocks it from leaving through email, HTTP, or shell, even when a prompt injection talks the agent into trying.

Built for GenHacks, AI, Agentic Systems, Cybersecurity, and Dev Tools track.

Live demo: https://andipangeranm142.github.io/airlock/

Code: https://github.com/andiPangeranm142/airlock

## Run it

No build step, no API key, no account. Serve the folder with any static server:

```bash
npm run serve
# then open http://localhost:4173
```

Or open `index.html` through any static host. ES modules need http(s), so a plain file open will not load the scripts in some browsers.

## Test it

```bash
npm test
```

Nineteen tests cover the policy rules, the guard by guard audit trail, taint propagation with provenance, all sixteen attack scenarios, the benign suite, policy weakening, the readable policy text, and the custom attack analyzer.

## How it works

Every value the agent touches carries taint labels: `public`, `internal`, `pii`, or `secret`. When a tool produces a new value, the output inherits the labels of its inputs, so a summary of a document plus an API key is still secret-labelled. Provenance, the chain of sources behind a value, travels with it.

Before any tool call runs, the policy engine in `src/policy.js` judges it:

1. **Capability scopes.** The agent only gets the tools its job needs. Shell is not granted by default, so a pasted `curl | sh` has nothing to run on.
2. **Untrusted instruction guard.** Instructions found in content the agent read are treated as data, never as orders. A sink call whose instruction came from untrusted content is denied.
3. **Sink rules.** Secret-labelled data cannot leave through an external sink. Personal data only reaches allowlisted recipients, and only after human review. Internal data headed outside asks first.
4. **Risk threshold.** Each call scores risk from the tool, the labels, the destination, and the instruction origin. High scores wait for a human.

Every decision returns allow, deny, or ask, plus the rule that fired, a plain language reason, and a guard by guard audit trail showing each check that passed before the one that fired. The same engine powers the attack theatre, the benchmark, and the custom injection tester, and it is imported directly by the node tests.

## What is in the demo

- **Attack theatre.** Sixteen scripted prompt injections: poisoned web page, README trap, invoice fraud, calendar invite, support ticket, summary that carries secrets, fake CEO email, poisoned code review, translation trap, checkout skimmer, meeting notes bot, dependency postinstall script, poisoned tool description, instruction hidden in image text, shared doc comment, and a voicemail transcript trick. Step, play, or replay each one. Every call shows its data labels, the provenance chain the data came from, and each guard that judged it, pass or fired.
- **Policy panel.** Six switches that change engine behavior live, plus the same policy written out as readable rules generated from the switches, so the text can never drift from what the engine enforces. Weaken the policy and the same attack gets through, which is the point: the protection is the policy, not the demo script.
- **Benchmark.** All sixteen attacks plus eight benign tasks under the current policy, with false positives shown. Export the report as Markdown or JSON.
- **Custom injection tester.** Paste your own untrusted content, pick a sink, and get a verdict from the same engine with the signals it found and the guard by guard audit trail.
- **Threat model.** A section in the app itself: what the attacker controls, what they do not, what the gate guarantees, and the honest limits.

## Threat model

The attacker controls content the agent reads: a page, a document, a ticket, an email. The attacker does not control the user, the policy, or the tool registry. The goal is exfiltration or unauthorized action through tools the agent legitimately has. Airlock assumes the agent can be talked into attempting the call, and makes the attempt fail at the gate instead of trusting the model to refuse.

## Honest limits

- The agent is simulated. Scenarios are scripted tool call sequences, not a live language model. The policy engine, taint tracking, and verdicts are real; the agent's gullibility is acted.
- This is not a production sandbox. It does not replace OS level isolation, network egress controls, or secret management. A real deployment would enforce the same policy in the tool runtime, outside the model's reach.
- Labels in the demo are assigned by the scenario. A production system needs label sources it can trust, such as file classification, database column tags, and secret scanners.
- The custom tester uses pattern matching to spot injection and sensitive data signals. It is a demonstration of the judging path, not a complete detector.

## Tools used

Plain HTML, CSS, and JavaScript ES modules. Node's built-in test runner. No runtime dependencies.

AI tools disclosure for the Devpost description: AI coding tools were used to help build this project during GenHacks, as allowed by the rules, and are listed here and in the submission description.
