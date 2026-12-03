# Original 402-test gate after the Exec HTTP-only fixture repair

The original three-project gate completed in one execution on Desktop: **402 tests run, 402 passed, 0 skipped, no retries**. The source patch remains an experimental maintenance CLI. No provider generation or input-count request was sent.

## Executed source and unchanged budgets

The complete selected source contains 5,404 registered files and 51,322,481 bytes. Its source snapshot is SHA256 `e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc`. The source index and all file bytes/modes were checked before and after execution. Exactly 86 ignored files produced by the already-run official formatter were separately captured and closed; they were not added to the source authority. The only later managed output admitted inside the source checkout was the original nextest configuration's `codex-rs/target/nextest/local/junit.xml`.

The [previous checkpoint](../codex_exec_http_only_fixture_v1/README.md) holds the 15 formatted Exec fixture files. There are 38 real calls to the Exec helper, plus one original helper definition; this is not 39 calls. The helper answers only `GET /v1/responses` with `Upgrade: websocket` using HTTP 426. Existing POST SSE fixtures, all original test cases and assertions, production WebSocket fallback/retry behavior, ordinary Core helper, the five resume CLI invocations and two original sleeps remain unchanged. The ordinary Core helper remains Git blob `4020a4d9acf8c3379f3d6c2bbe178e2035dc9d89`.

The original command was:

```text
just test -p codex-api -p codex-model-provider -p codex-exec --features codex-exec/maintenance-inspection --locked --test-threads=8
```

The owner retained 1,800 seconds plus 3 seconds for cleanup. The original nextest configuration retained a 60-second selected-test limit, one retry and eight test threads. The completed run used no retry.

## Observed results and cost

| Observation | Result |
| --- | --- |
| Original build/list command | PASS, 985.445128209 seconds; no tests executed |
| Selected eight-case invocation | 8/8 passed, 0 retries; 138.533043002-second owned command |
| Selected resume case | 38.524 seconds; one WebSocket upgrade and one HTTP POST per each of five CLI invocations |
| Complete three-project invocation | 402/402 passed, 0 skipped, 13 slow, 0 retries |
| Complete nextest test phase | 171.366 seconds |
| Complete owned command including its build | 780.673927624 seconds |
| Owned cleanup | 0.006717741 seconds; all owned descendants reaped |
| Complete observer including source/ELF readback | 837.230406480 seconds |
| Resume case within complete gate | 46.410 seconds |
| Original complete run UUID | `935b0371-f157-480b-b8ad-4cecc088c747` |
| Model generation / input-count calls | 0 / 0 |

The complete gate's source, formatter auxiliary and original raw streams are closed. Cargo changed compiled inode metadata during the complete invocation. The observer therefore performed new independent full-byte SHA checks; the resulting CLI (1,104,867,512 bytes, `c40326d930ba4ccb490b64ced79db0bcbab2632432671aa1ea1b662ff1940ab4`) and test ELF (809,056,392 bytes, `0a538786e91dab563057b7f49f6660038a8920d8aab2e348a09dfb33ce7ce755`) are byte-for-byte identical to the original source-bound build. Inode equality is explicitly false in the report, while full byte equality is true.

## Failures retained

The earlier full-gate seven timeouts remain in the preceding immutable evidence commit `3c4cf4dbc62a8a3a48eeb8093388afc1ab5a4cd4`; this result does not rewrite them. This archive also retains the zero-test file-set rejection, the first auxiliary observer's mistyped expected helper digest, the second auxiliary observer's invalid `git check-ignore -z` invocation, and their exact original output. The corrected third auxiliary reader closes the exact 86 formatter files and every real ignore rule.

The eight-case execution itself passed, but its original observer rejected the new nextest JUnit file. Its original HOLD is retained. A separate read-only reader closed that **same execution**, original UUID, raw streams, full source and all eight cases. No case was rerun to replace that HOLD. The complete 402-case invocation explicitly declared the one original JUnit path before starting.

The later text-transport v1 rejected its post-read `stat_result` comparison; it compared access-time metadata as well as file identity. Its source, stderr and authoritative failed terminal are retained outside the archive in this directory. The v2 transport compares dev/inode/mode/link/owner/size/mtime/ctime and the complete pinned content, while allowing the access-time effect of reading. It changes no original result or artifact.

## Full evidence transport

`complete-originals.tar.xz.part0000` through `part0012` concatenate to 562,356 bytes with SHA256 `e0ed53a7e16e71155274bd919310acfc1434ac9cff8c2e19734cc47456d42a80`. The XZ stream has a SHA256 check and was consumed through its complete EOF with no appended compressed data.

The archive contains 156 nodes, 124 regular files and 16,655,426 logical file bytes. `INDEX.json` binds every path, kind, mode, owner, original nanosecond mtime, size and content SHA. The included original receipts, raw stdout/stderr, source and auxiliary snapshots, both JUnit documents, execution drivers and custody failures were read back in full. Two old retained ELF copies totaling about 1.9 GB remain at their recorded private paths; their original complete-copy/full-hash receipts and explicit exclusions are included. Their bytes are not represented as part of this archive.

Run the independently executed standalone reader from this directory:

```text
python3 verify_archive.py
```

It verifies all chunk bytes and Git blob identities, the single complete XZ stream, every archive member, the original source/auxiliary equality, the exact raw test streams, and all 402 unique cases under the original JUnit UUID. `READER-REPORT.json` records its actual successful run, with zero new tests.

## Remaining authority boundaries

This closes the three-project regression gate for the namespace counter and HTTP-only fixture source. It does not qualify a paid maintenance campaign, the frozen model's provider availability, an independent tool-execution allowlist, lossless parameter-schema serialization, or the final single-authority CLI execution/count/cap/usage integration. The eight historical tasks, frozen `gpt-6.1-sol/high`, four rounds, 125,000 tokens per cell and 2,000,000 total-token limit remain unchanged. Product Runtime/Hepta sources and the common installed campaign are not modified by this evidence commit.
