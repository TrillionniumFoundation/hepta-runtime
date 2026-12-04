# Original resume test with a real local Git fixture

This evidence checkpoint preserves three separate observations. It does not qualify the pending revision 7b or replace any earlier failed gate. The previously qualified revision 6 and its 398/398 result remain separate.

## Why this fixture was introduced

The earlier unchanged-test syscall observation found that the five Codex executions finished the test body in 58.19 seconds, while background curated-plugin Git descendants kept the traced process tree alive beyond the original 60-second deadline. The raw trace and its original HOLD are preserved in the preceding codex_resume_diagnosis_v1 checkpoint and in the recorded durable host paths.

The fixture uses the official repository's own local-rewritten-remote testing pattern from openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea, codex-rs/core-plugins/src/startup_sync_tests.rs. It creates a real work repository, commits two required plugin manifest files, clones a real bare repository with --no-hardlinks, and redirects exactly https://github.com/openai/plugins.git to that repository through a child-only GIT_CONFIG_GLOBAL file. Git itself is the actual executable. Plugins remain enabled. Other transports are refused. No user global Git configuration or account credentials are changed.

The fixture repository HEAD is 438283f8e4b988cbfdb4e1ad6220783bec38863e. Both required members are read from that exact Git object and compared with their original bytes before the test.

## Observations retained

| Observation | Actual result | Scope |
| --- | --- | --- |
| Fixture preparation v1 | HOLD before any test | The unmapped HTTPS negative control returned nonzero as required, but the observer expected an English message and received a localized message. All seven actual preparation commands and the original refusal remain recorded. |
| Fixture single-test v2 | Original test body passed in 55.47 seconds; owned command returned 0 in 55.854856204 seconds | Only the negative control's locale was made explicit. The real test retained its environment, source, assertions, original 60+3 budget, and original executable bytes, with the child-only Git fixture and Git trace added. No complete-gate qualification follows from this single-test result. |
| Original complete project gate with the same fixture | HOLD; 402 tests run, 401 passed, the same resume test timed out twice at 60.007 and 60.006 seconds; zero skipped | Original three packages, --locked, maintenance-inspection feature, eight test threads, original nextest 60-second limit and one retry, and original 1800+3 outer budget were retained. |

The failing test is suite::resume::exec_resume_last_respects_cwd_filter_and_all_flag in codex-rs/exec/tests/suite/resume.rs. It performs five CLI executions and two 1100 ms sleeps. The complete gate's owned command returned 100 after 490.379851609 seconds including its build; nextest reported 174.622 seconds for the tests. Owned cleanup completed and no descendants remained.

The local Git fixture removed the external Git dependency for this test, but it did not close the complete gate's remaining timeout. The single-test success must not be substituted for the complete-gate HOLD. No additional full-gate rerun is justified without a concrete new fix.

## Byte custody and limits

The three REPORT.json files below are the complete original bytes, not a JavaScript reserialization; their 64-bit timestamp fields are preserved exactly. The corresponding observer files are the exact code passed to the original durable process requests. Complete child stdout, stderr, receipts, source snapshots, and Git trace streams remain at the durable Desktop paths named in the reports. This checkpoint does not claim that those larger streams have all been copied into Git.

The final full-gate report is 11822 bytes, SHA-256 14b9a3eca04fb59b3f639afdf15c7d1268c2b74a1c80888fb04294d1199f9a2c. Its complete stderr is 81171 bytes, SHA-256 a84bd2ad139b32736af0cd37cd441ebc15ea9a48298cbd0d0e81d6e5ffa9802b. The exact source inventories before and after the gate are equal: 5403 recorded members, 1257222-byte inventory, SHA-256 9ef366a5d9f51d5e5d6a0ac3aeaf328768bec46d02d74051b731d713d8097bd2.

Study model requests and input-token-count requests remain zero. The eight historical tasks, parents, private oracles, gpt-6.1-sol/high selector, four-round limits, 125000-token cell budgets, and 2000000-token study budget are unchanged. The pending CLI revision is not admitted as a paid provider or a qualified end-to-end study executor.
