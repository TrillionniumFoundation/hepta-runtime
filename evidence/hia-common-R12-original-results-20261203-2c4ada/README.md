# R12 original installed results

The common installed candidate remains **HOLD**. This evidence-only update retains the original AI395 installation failure and the independent installed-CI cold-replay timeout. It does not upgrade a component result to acceptance, authorize a new model request, or rerun either failed campaign.

## Exact source pair

- Runtime R12: `265b8f3653ff99466f881749054416c259c15dc1`, tree `a5ddc19f40ce2ecedc659a547f65441f4d3d16a9`.
- Hepta delivery D: `b58405d7742b7f132a28ed4a63209724acd85dbc`, tree `dc539c850b1f93a195c61864f49145c72d8df635`.
- D derives from source candidate F `2a5c6a88ef129ee39536df1a47643c32d70c2209`; the common tuple binds both F and D.
- The registered AI plan and original registration are retained verbatim in `ai-installed/`.

## Original outcomes

| Observation | Actual result |
| --- | --- |
| AI395 common installed campaign | Acceptance child exited 1 after 728.237054634 seconds; no campaign timeout. Public default/false child exited 1 after 722.346191592 seconds. |
| AI395 cold replay | Passed the original 180-second work and 3-second cleanup contract: work 96.272760843 seconds, cleanup 0.018017029 seconds; no remaining processes. |
| AI395 cold toolchain | Work 34.220029075 seconds, cleanup 0.020027902 seconds; success. |
| AI395 release toolchain / source bootstrap | Work 31.887972892 / 11.783158298 seconds; both original owners returned success. |
| AI395 release construction | Native owner returned 65 before release value/LLVM/distribution publication. The actual source builder is 812797 bytes, SHA-256 `6cd7d54def674af26ba3ddbb70c5233ace45e1567b708f6ef32e24f9916b13e3`. |
| Installed CI, run 47191671940, job 144558561595 | Failed during cold replay: work 180.005340322 seconds; timeout status 2, leader return code 124; cleanup 0.034747907 seconds, zero remaining processes, final scan empty. |
| Installed-CI cold toolchain | Passed: work 63.249700862 seconds, cleanup 0.006481718 seconds. |

The AI source-builder identity differs from the old release-plan binding. The release trace identifies the native-owner failure; the separate complete release-DAG audit and successor construction determine every dependent binding before a new candidate can be qualified. The failure trace alone does not identify a particular failing guard.

Neither failed installed campaign reached the real eleven-tool MCP acceptance, adopt/rollback lifecycle, final loaded-byte qualification, or fresh-Agent experiment. No model requests were made by these readback jobs. Zero native calls in a reader report describes that reader only; the original campaigns executed native tools.

## Original budgets and receipts

Original cold work/cleanup budgets remain 180 + 3 seconds. AI campaign registration retains acceptance 43200 seconds and lifecycle 8100 seconds; the public observer's own limits remain in its original command record. No successful earlier standalone cold run replaces this installed campaign.

The six process-owner receipts are complete original binary `HIACOR01` records, not JSON. Their variable extent is decoded from the header and checked against the recorded process tables. The original timed-out CI receipt is 1144 bytes; each of the five other receipts is 464 bytes. All cleanup statuses remain visible.

## Retention and coverage

`FILES.json` lists all 32 payload files in this commit with exact bytes, SHA-256, Git blob identity, and mode. Gzip entries use lossless compression of original JSON/trace bytes; the full-file inventory also retains the uncompressed source hashes.

The original AI campaign directory was fully inventoried: 2583 regular files, 1961900682 bytes. The complete inventory is retained as `ai-installed/all-original-files.json.gz`; this Git payload does not contain all 1.96 GB.

An independent Mac copy of the selected AI original-record archive was fully read, including CRC and SHA-256 for all 188 members (185 selected original files plus three provenance records). It contains all 75 journals, all 15 source-product archives, process-owner receipts, complete cold/release traces, and reports. The ZIP is 234100122 bytes, SHA-256 `83fda3755501bfbc315ce5c182b81ec6e106e0630e85e4dab0043c7d62318dad`; both the AI original and the independent Mac copy are retained. That ZIP is not embedded in this Git payload.

The installed-CI artifact was downloaded completely and all 2117 members were independently checked. ZIP: 316582213 bytes, SHA-256 `5ad012f9f8db2be3d89e1e21edb4c74ec60acb7d6d4becadb688af06a451fbb4`, artifact ID 15766874753. Earlier interrupted download and expired-URL attempts remain distinct failures; the final readback verifies the complete original artifact without rerunning CI.

## Review

Use the original reports and binary receipts for outcomes, and the retained readers for the exact decoding and inventory procedure. Trace compression is for transport; decompress before examining complete `execve`/child-exit records. A trace lacking wall-clock timestamps cannot establish per-phase parent wall time.

This commit changes evidence files only. All original code, fixtures, budgets, source bindings, and failed outcomes remain intact.
