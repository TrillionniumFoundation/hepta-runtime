# Exec HTTP-only fixture source checkpoint

Status: source and the complete original formatter are closed; target regressions and the complete 402-test gate are still pending. This checkpoint does not qualify a new maintenance CLI or admit any model or input-count request.

## Exact scope

The whole Codex 44918ea10c0f99151c6710411b4322c2f5c96bea source search found 38 method calls to TestCodexExecBuilder.cmd_with_server in 13 Exec suite files and one shared method definition. The shared Core helper remains byte-identical to Git blob 4020a4d9acf8c3379f3d6c2bbe178e2035dc9d89. There is no caller of this helper in another crate, and the Exec suite has no dedicated WebSocket test; the only prior WebSocket references in it were the resume HTTP fixture and its request observations.

A private Exec-only asynchronous wrapper now registers a low-priority HTTP 426 response for the exact GET /v1/responses route with Upgrade: websocket, then calls the original unchanged command builder. Its 38 callers use the same command arguments, assertions, and mock POST SSE responses. The resume file retains its five real CLI executions, two 1.1-second sleeps, cwd/resume assertions, and all five actual GET/POST observations; its duplicate local 426 registration is removed. The new wrapper is registered in the existing suite module list. The full change is 15 test-source files: 13 callers, the module list, and one private helper. No tests are added or removed, and the expected full project gate remains 402 tests.

Production WebSocket retries, provider configuration, model selection, task/parent freeze, original 60-second test deadlines, one retry, eight test threads, and 1800-second project gate are unchanged. The existing Bazel macro in defs.bzl includes tests/** as runtime and compile data, so the new module is already covered by that source rule; Bazel execution is not claimed.

## Actual source closure

The independent source contains 5,404 files and 51,322,481 logical bytes. Its complete source inventory is 1,257,445 bytes with SHA256 e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc. Every prior source path was read, all fifteen allowed deltas were checked, and the previous 5,403-file source remained unchanged.

Desktop job 1a23c96cf42-e37d-59e0 ran the full original just fmt successfully in 301.857109822 seconds and retained complete cleanup. It subsequently held because the observer had cloned with --no-checkout and copied source without populating the Git index. Its original HOLD is not rewritten. The first index reader also held when its original Git ls-tree call reached the 30-second deadline with partial output; that failure and its complete cleanup remain recorded.

Desktop job 1a23ca9fa40-e37d-5bb3 independently closed this metadata issue in 40.138417350 seconds under unchanged per-command 30+3 and outer 300-second limits. It verified that the original index was empty, populated it using normal git read-tree HEAD, compared all 5,389 original mode/blob entries, and read all original stdout/stderr bytes. Full source inventories were read with eight workers. Git stdout and stderr were captured directly into owned ordinary files; the unchanged owned-process helper retained descendant and deadline control, and the reader checked all full-byte hashes afterward. The successful Git ls-tree took 18.289016490 seconds. This proves this invocation passed; it does not establish a unique cause for the earlier low-CPU timeout.

The new source-index report is 29,134 bytes with SHA256 8211cbb083887ac63cf2fd71053c81582bacedfa7c1f8ae01a7195096090ed4e. The original formatter was not repeated to obtain this result.

The previous complete project gate remains the 395-pass, seven-timeout HOLD preserved in commit 3c4cf4dbc62a8a3a48eeb8093388afc1ab5a4cd4. New target and full-gate results will be appended separately. No result is selected away.
