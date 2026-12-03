# Pending adaptive-controller source

These five exact formatted source files are an independently retained successor to the active revision-six patch. They have **not** replaced `../stage1.patch` or its full-source manifest. The preimage/postimage map is in `manifest.json`; the new authentication helper has an absent preimage.

The controller grants the original adaptive loop the maximum remaining output allowance after counting its complete input. It does not turn four maintenance decisions into four provider requests. Completion checks usage without releasing the in-memory reservation, syncs the durable journal, then releases the completed charge. The authentication block was extracted without changing its checks.

Desktop ran the original complete formatter, scoped `just fix`, and the full original three-project `just test` with eight test threads. Formatting and fix passed. All six new controls passed. The complete gate ran 404 tests: 403 passed, one original five-session resume test timed out, zero skipped. The original 60-second per-test threshold and one retry were retained; the full gate is HOLD. The complete original report and stderr are preserved here. This source is not a qualified executable or provider admission.
