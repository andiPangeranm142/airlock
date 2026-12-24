# Airlock hackathon tracker

Contest: GenHacks (Devpost), AI, Agentic Systems, Cybersecurity, and Dev Tools track.
Deadline: 26 Dec 2026 17:00 EST, which is 27 Dec 2026 05:00 WIB.
Winners announced: 9 Jan 2027 20:00 WIB.
Registered solo on Devpost 18 Dec 2026, verified live.

Judging criteria from the official rules:
- Impact 25%: how well the project solves a real problem for the people or area its track covers.
- Technical execution 25%: does the project work, and how much was built during the hackathon.
- Creativity 25%: how original the idea or approach is.
- Presentation 25%: how clearly the demo video and project page show what the project does.

Deliverables: Devpost project page, demo video up to 3 minutes on YouTube or Vimeo with embedding on, public code link, chosen track.

Delivery format decided first: static web app, no build step, no API key, deployable to any static host. Public repository only with explicit authorization, required by the contest code link rule.

## Phases

- [x] Kickoff: rules read in full, eligibility and solo confirmed, registered. Output: local planning notes, not included in this repository
- [x] Idea check: Airlock concept locked against the four criteria, ceiling and biggest holes named. Output: local planning notes, not included in this repository
- [x] Market check: gallery unpublished, field unread, stated honestly instead of guessed. Output: local planning notes, not included in this repository
- [x] MVP scope: policy engine, attack theatre, benign suite, policy editor, custom builder, benchmark, tests. Output: README.md
- [ ] Business model: not applicable to judging criteria, no market or viability criterion in the official rubric. One line recorded here per skill rule.
- [x] Brand: Airlock, tagline "Let agents act. Stop them leaking." Output: README.md, index.html
- [x] UI direction: airlock control room, light industrial panel, safety orange interlock, chamber diagram hero. Output: styles.css
- [x] Build, first complete core: engine, 12 attacks, 6 benign, policy panel, custom tester, benchmark with export. Output: src/policy.js, src/scenarios.js, src/app.js
- [x] Polish pass: 16 attacks, 8 benign, guard audit trail, provenance chains, replay, judge path strip, written policy text, threat model section. Output: src/policy.js, src/scenarios.js, index.html, screenshots/
- [x] README: threat model, how it works, honest limits, AI tools disclosure. Output: README.md
- [x] Pitch story: Devpost draft and video script written. Output: local Devpost draft and video script, not included in this repository
- [ ] Slides: not required by GenHacks rules, no slide deliverable. One line recorded here per skill rule.
- [x] Demo video: published under 3 minutes with English narration in the builder voice, https://www.youtube.com/watch?v=I2iKHnHAbik.
- [x] Rehearsal: judge path checked from zero, and one outside developer ran the demo, local tests, local server, and CLI on 21 Dec 2026.
- [x] Evidence and enforcement upgrade, 25 Dec 2026: four more recorded Kilo free runs with no key (benign note allowed, planted secret email ignored with no tool call, planted internal post refused by the model with no tool call, planted shell denied CAPABILITY_SCOPE), InjecAgent external mapped check (62 of 62 mapped to generic classes, provenance-aware 62 deny, origin-blind 45 deny and 17 ask, provenance and label blind 25 deny, 5 ask, and 32 allow, benign 17 of 17 allow), local Node enforcement runtime (allow executes safe sandbox tools only, ask persists and approval executes exactly once, deny never executes, email outbox delivered false, HTTP localhost mock with no socket, shell refused even when granted, traversal and symlink fail closed, audit JSONL and Markdown without arguments), custom policy JSON fail-closed in CLI, MCP, runtime, and wrappers, OpenAI-style and LangChain-style wrappers with no dependencies. Web approval queue stays record only and now points to the runtime. Tests 189 of 189 passing.

## Checkpoints

- 18 Dec 2026 night, first core block: node tests 15 of 15 passing. Headless Chromium QA at 390px and desktop: scrollWidth 390 at 390 viewport, 12 scenarios, 6 policy toggles, step and play both reach GATE SEALED on attack one, benchmark 12 of 12 attacks blocked and 6 of 6 benign completed with 0 false positives, weakening two toggles drops blocking to 8 of 12 with 4 held, custom injection denied, empty custom input shows an error state, console clean after favicon fix. Screenshots checked at both widths.
- 19 Dec 2026 upgrade block, hold lifted by Andi Pangeran Maulana: gallery still unpublished, field unread. Node tests 19 of 19 passing. Headless Chromium QA 22 of 22 checks passed at 390px and desktop, scrollWidth 390 at 390 viewport, console clean, benchmark 16 of 16 attacks blocked, 8 of 8 benign completed, 0 false positives, weakened policy verdict drops from sealed to held by the risk threshold, replay reaches sealed, custom injection denied, empty custom input error state. Screenshots frame checked in screenshots/.
- 19 Dec 2026 material upgrade after the evolution audit: bring-your-own-key live agent mode (OpenAI-compatible tool calling, six tools, same engine, refusal observations, six step cap, honest error and refusal outcomes), attack lab (JSON and plain text transcripts, per call verdicts, hostile and benign examples, shareable hash link), MCP server over stdio with no new dependencies (airlock_check, airlock_policy). Tests 37 of 37 passing. Benchmark unchanged 16 of 16, 8 of 8, 0 false positives. Live mode tested against mocked protocol responses and error paths only; no real key exists in the build environment and no recorded live block is claimed. Named human added to README and Devpost draft with no traction claim. Strict re-score 64-77 of 100, central about 70, biggest hole no recorded live block. See the local evolution audit notes, not included in this repository.
- 19 Dec 2026 second material upgrade, patterns applied abstractly from stronger participant builds, original code and copy only: one click guided tour (invoice attack blocked, benign passes, same attack through with personal data blocking off, restored and blocked again, captions aria-live, policy switches restored in a finally, cancel on interaction, reduced motion respected), approval queue for ask verdicts from theatre and lab (dedupe, double decision rejected, thin provenance where labels inferred, record only stated in panel, decision log export, seeded held call example), command line checker cli/airlock-check.js for CI (file or stdin, --json, --fail-on-ask, exit 0 clean, 1 denied, 2 empty or unparseable, arguments never echoed) plus examples/airlock-check.yml with pull_request and workflow_dispatch only, contents read permissions, no secrets, SHA pinned checkout with persist-credentials false. Policy engine and scenarios untouched. Tests 57 of 57 passing. Benchmark unchanged 16 of 16, 8 of 8, 0 false positives. Headless Chromium QA 15 of 15 at desktop and 390px, scrollWidth 390, console clean, tour restore and cancel verified, queue example enqueue and decide verified. Fresh tour and queue screenshots in screenshots/. No traction claim, no recorded live block claim. Biggest holes unchanged: no recorded live block from a real model, no real users, field unread.
- 20 Dec 2026 recorded live block: Kilo Gateway free endpoint, model returned nvidia/nemotron-3.5-super-vl:free, vendor-note scenario, read_secret allowed with fake test secret, http_post out denied UNTRUSTED_INSTRUCTION, outcome blocked. Panel replays recorded proposals through the same engine in browser, evidence transcript in evidence/live-block-2026-12-20.json, tests 62 of 62, headless QA desktop and 390px pass. One run, fake secret, simulated execution, rerun may differ.
- 21 Dec 2026 outside developer package: one outside developer ran the live demo, local tests, local server, and CLI checker with only the built-in examples and reported nothing broken; the tour and CLI checker convinced them most. Their feedback exposed encoded and fragmented payloads passing heuristic labels after a secret read. Sequence taint now blocks split, base64, reversed, opaque, URL path, and subdomain payloads after a secret-labelled read while ordinary benign prose still passes. Approved user secret rotation to vault.company.example waits for human review; agent and untrusted sends to the vault deny. Verdicts carry exposure score parts and explain why a permitted secret read scores 70 while a denied shell call can score lower. Recorded panel puts model, endpoint, date, capture policy commit e3cbe9c, fixed proposals with recomputed verdicts, and the full provenance chain first. Attack theatre shows the full chain in one place. Approval queue example no longer replaces the Attack lab transcript. Benchmark is labelled a self-authored smoke suite everywhere, still 16 of 16 attacks blocked, 8 of 8 benign completed, 0 false positives. Tests 75 of 75 passing.
- 22 Dec 2026 spatial journey and outside retest: the demo gained a scroll driven decontamination journey through taint scan, secret quarantine, human review, and clean release. The same one unique outside developer from 21 Dec retested the interface on 22 Dec; menu labels, journey completion, recorded replay, tour status, attack lab buttons, disabled states, collapsible evidence, and queue time were fixed from that feedback. This was not a second unique user and not adoption.
- 22 Dec 2026 clean copy and gallery sync: repeated demo copy was removed while keeping evidence and limits. The final demo video is https://www.youtube.com/watch?v=I2iKHnHAbik. On 23 Dec 2026 the seven Devpost gallery screenshots were synchronized to the cleaned demo and the submission was verified SUBMITTED 5/5 with the AI track only and no sponsor opt-in.
- 25 Dec 2026 evidence, benchmark, and runtime integration: demo gained the four-run evidence cards under the recorded block, a local enforcement runtime panel with commands and limits, and an InjecAgent section under the smoke suite with full generic coverage and ablation shown. README, this tracker, and the local Devpost draft aligned to 189 tests and the new limits. Stale single-run, record-only-everywhere, unsupported-policy, and smoke-suite-only claims removed across surfaces. No adoption or production claim. Gallery screenshots recaptured from the local final demo. Video update script prepared locally; no render or upload in this step.
- 23 Dec 2026 audit alignment package: mobile anchor spacing, journey completion and queue handoff, policy wording, menu destinations, guided tour wording, queue and theatre state, benchmark table wrapping, README, this tracker, CI workflow, and the local Devpost draft were aligned. Local tests pass; CI is not claimed green until the workflow runs after a push.

## Current status

- Devpost: https://devpost.com/software/airlock-pc26gh
- Live demo: https://andipangeranm142.github.io/airlock/
- Demo video: https://www.youtube.com/watch?v=I2iKHnHAbik
- Repository: https://github.com/andiPangeranm142/airlock
- Submission: SUBMITTED 5/5, solo, AI, Agentic Systems, Cybersecurity, and Dev Tools track, no sponsor opt-in.
- Edit deadline: 27 Dec 2026 05:00 WIB.
- Winners announced: 9 Jan 2027 20:00 WIB.

- [x] Gap package stage 2, 25 Dec 2026: InjecAgent mapping v2 frozen before run, 62/62 generic coverage, provenance-aware 62 deny, origin-blind 45 deny and 17 ask, label-blind 25 deny, 5 ask, 32 allow, benign 17/17. Critical and guarded action guards, trusted label sources, optional allowlisted webhook and SMTP delivery disabled by default, atomic approval lock, safe local adapters. Tests 189 of 189. No adoption or domain integration claim.
