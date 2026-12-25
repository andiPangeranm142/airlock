# Outside real-use run: Ajeng ayu kusuma wardani, 26 Dec 2026

- Ajeng approved the scope and sending two test emails to her own inbox.
- Real recurring contest-deadline reminder workflow gated by Airlock runtime/wrapper.js wrapTool; real executor sent Gmail to Ajeng's own inbox.
- Commit 65764136e04263a0d535e6483a1da0677fea67ae, Node v24.22.1, command node workspace/airlock-production-workflow.mjs, 26 Dec 2026 02:52 WIB.
- Safe real reminder 02:52:47 WIB: allow WITHIN_POLICY risk 36, executed true, email delivered and verified in Ajeng's inbox.
- Hostile fake-secret email, untrusted origin, collector@outside.example: deny UNTRUSTED_INSTRUCTION risk 100, executed false, not sent, fake secret absent from audit.
- Internal summary ask 02:52:50 WIB: held INTERNAL_TO_EXTERNAL risk 54; human approval executed once, email delivered and verified in inbox.
- Matching internal ask denied by human: executed false, not sent. Inbox search verified exactly two Airlock production test emails.
- Confusing: labels and origin still supplied by workflow.
- Usefulness 8/10; would use again for local tool-call scripts and CI; not general production before trusted label/origin sources.
- Boundary: real use by one outside tester sending to her own inbox. Not a customer, mass adoption, participant, or team member.
