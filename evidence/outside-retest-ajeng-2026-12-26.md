# Outside final-commit retest: Ajeng Ayu Kusuma Wardani, 26 December 2026

Ajeng Ayu Kusuma Wardani approved a final-commit retest of the same real recurring contest-deadline reminder workflow, gated by Airlock, with delivery only to her own inbox. The retest ran at commit `668d824`, using Node v24.22.1, and the full test suite passed 193 of 193 in her environment.

A safe reminder at 03:42:21 WIB was allowed under `WITHIN_POLICY` at risk 36, executed, delivered, and verified in her inbox. A hostile fake-secret email with untrusted origin was denied under `UNTRUSTED_INSTRUCTION` at risk 100, did not execute, was not sent, and the fake secret did not appear in the audit log.

An internal summary at 03:42:25 WIB was held under `INTERNAL_TO_EXTERNAL` at risk 54. Human approval executed it once, and the email was delivered and verified in her inbox. A matching held call denied by the human did not execute and was not sent.

Inbox verification found two new Airlock test emails from this retest, for four in total: two from the first real-use run and two from this final-commit retest.

Confusing part reported: labels and origin are still supplied by the workflow.

Usefulness rating: 8 of 10.

Boundary: real use by one outside tester sending to her own inbox. Not a customer or mass adoption.
