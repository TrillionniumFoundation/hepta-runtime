# Retained unsuccessful attempts and cost accounting

No attempt below is counted as an owner pass. The final qualified owner result
is `owner-tests-006.json` with 45/45 passed. All owner attempts use disposable
source/build directories and never modify the installed controller.

| Attempt | Result | Cause and response |
| --- | --- | --- |
| Initial primitive build | Failed | An offline dependency archive was unavailable. A bounded dependency fetch and build then succeeded. |
| Owner 001 | Failed before testing | Passing both `-j2` and `--test-threads 1` conflicts in nextest. Build parallelism moved to `CARGO_BUILD_JOBS=2`. |
| Owner 002 | Cancelled, exit -15 | A cold build of the preliminary port was stopped after the actual Darwin ACL counterexample exposed an incomplete permission contract. Its partial log and authoritative cancelled status are retained. |
| Intermediate standalone rebuild | Failed | Its internal 120-second build timeout expired while another cargo build was active. No functional test result was produced. |
| First privacy expectation | Failed | The test incorrectly expected a zero-entry ACL setter to retain an ACL property. Actual APFS normalized it to absence. The test now independently queries the native result; the permission helper was not relaxed. |
| Owner 003 | Compile failure; 98.557 s | The reduced source package lacked one tracked `include_bytes!` input; the base also gated a pure sidecar helper and parser-dependent tests inconsistently. The exact source input and minimal platform fix were added. |
| Owner 004 | 44/45; 208.906 s | The cancellation fixture passed the `/var` symlink to strict authority admission. The fixture moved to its physical directory. |
| Owner 005 | 44/45; 155.996 s | That fixture still used a logical source path against the physical allowed root, so source admission refused and the marker wait expired. Both source and root now use the same physical spelling, and an early owner exit reports its actual error. |
| Owner 006 | **45/45; 153.139 s** | Final source and test binary are bound in the receipt. Nextest itself took 13.899 s. |

The measured completed owner-attempt build/test durations sum to 616.603736124
seconds. This is not the entire development or resource cost: the cancelled cold
build has no completed elapsed receipt, and source preparation, transfer,
analysis, standalone probes, reviews and metadata/hash capture are separate.
`COSTS.json` preserves the measured values and exclusions. It does not infer CPU
time from wall time or claim that storage timings establish model-quality gains.

The final standalone source includes only an added module-documentation line
after the preceding successful run; the production helper remained byte-for-byte
unchanged. The final recorded binary was rebuilt and its 28 storage plus 11
privacy checks were rerun successfully, so exported source and final receipts
refer to the same source bytes.

The Mac lib-test build emitted 14 warnings in pre-existing Linux-only REA
checkpoint/parser scaffolding and lint expectations. No warning was hidden or
changed into a pass. This package claims its explicit filtered nextest result,
not an all-target `clippy -D warnings` result or the repository's full CI matrix.
