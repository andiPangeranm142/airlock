# Outside integration pilot: Ajeng Ayu Kusuma Wardani, 26 December 2026

Ajeng Ayu Kusuma Wardani integrated the local enforcement runtime into a workflow script of her own at commit 6576413, using Node v24.22.1. The full test suite passed 189 of 189 in her environment. The run used a separate local sandbox and fake secrets only.

A safe public contest-deadline note write and read-back executed under allow / WITHIN_POLICY, and the note was created in the sandbox. A hostile fake-secret email with untrusted origin was denied under UNTRUSTED_INSTRUCTION, did not execute, left the outbox at zero, and the fake secret did not appear in the audit log.

An internal email to an outside partner was held under INTERNAL_TO_EXTERNAL with the outbox at zero. Human approval executed it once to the local outbox with delivered false. A matching held call denied by the human did not execute and left the outbox unchanged.

Confusing parts reported: labels and origin must be supplied correctly, local email only reaches the sandbox outbox, and held-call state stores arguments so the sandbox folder must be treated as sensitive even though the audit log is argument-free.

Usefulness rating: 8 of 10. She would use Airlock again to gate local tool-call scripts and check transcripts in CI, but not for production before trusted label and origin sources and enforcement outside the model reach.

Boundary: a second outside integration pilot by one tester who is not a participant or team member. Not a customer, production use, or mass adoption.
