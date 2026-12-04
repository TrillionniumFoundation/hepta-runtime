# Retained unsuccessful attempts and cost accounting

Unsuccessful attempts below are not counted as owner passes. The final Mac owner result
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

## Independent Linux follow-up

The independent Linux source overlay passed 39/39 owner tests with no retries.
Its source includes the separate QR commit and excludes the noncompiled REA
ledger; see `LINUX_QUALIFICATION.md` for the exact binding.

Preparation failures remain failures. The first nextest installation exhausted
the system temporary-directory quota (exit 101; 384.343255568 seconds). Two
owner builds were deliberately cancelled (exit -15; completed elapsed receipts
unavailable) while restoring original tracked fixtures and moving temporary
files into the isolated task directory. A subsequent offline build missed the
locked `aho-corasick` archive (exit 101; 0.128708362 seconds). The first nextest
attempt missed `aead` during its all-features metadata query (exit 102;
0.336403450 seconds), before any test ran. The final locked driver allowed
registry downloads and then ran all 39 selected tests.

The successful owner build took 441.714459840 seconds, and the successful test
driver took 40.104364498 seconds, of which nextest reported 11.081 seconds for
tests. These timings exclude source recovery, review, transfer and cancelled
work. Original receipts, exact job identifiers and unknown durations are retained
in `evidence/linux/failures.json`; no missing duration is imputed as zero.
