# Runtime b927 / Hepta 1775: retained joint qualification

## Completed original full Runtime CI

The original [Runtime CI run 48870000397](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48870000397) completed successfully at 2026-12-11 22:00:24 UTC. [full-ci.json](full-ci.json) records original identities, every job step, complete retained log hashes, unchanged skips and original release-test artifacts.

| Original job | Checked-out commit | Tree | Isolated tests |
| --- | --- | --- | --- |
| Exact source, 150283760611 | b927111f0c2086d5c7a2ac2ff8b10b9d35732b1f | 74b69169476bc46bcfff00640363e1a89c72c734 | 2736 passed / 46 skipped; 2691 passed / 34 skipped |
| Prospective merge, 150283759370 | 802c5cc82f84cbdeeeaf1f4a7bfe2e7545363a73 | 74b69169476bc46bcfff00640363e1a89c72c734 | 2736 passed / 46 skipped; 2691 passed / 34 skipped |

The prospective commit has main `5953493e7da60a2b1a8c3a0675162a4766a01fce` and candidate `b927111f0c2086d5c7a2ac2ff8b10b9d35732b1f` as its ordered parents. Its actual checkout is confirmed by the original job log. Both jobs pass both configurations of check, Clippy and isolated tests, the original ownership/evidence regressions, release build, actual JavaScript MCP cancellation/recovery, and stderr-backpressure response checks. The exact-source lane also passes its original release parser/syscall-denial and independent ZIP checks.

Complete decoded original logs are retained as UTF-8, with hashes and byte counts in the JSON. All five original release-test artifact archives were downloaded and verified against their GitHub digests; original JSON reports are retained. Both actual release images have SHA-256 `ce4fbd45382636dd14f2dc2fe3c7e63dc15d488cd4f27d33a8a6633fbd813dd5`. Their backpressure reports record unchanged images and clean tracked source trees. These are the original runs, without retries, replacement sources, relaxed limits or production changes.

Hepta merge `3a418e4cd05aab4fd255be9631b013bb2244eb31` incorporates qualified `1775befa43cdb540e5083e4201cb906ad9ad28e8` with identical tree `bbbeb7a46971a24c865aeb847f33d11d6dce9456`. The joint workflow keeps the original 1775 pin. The earlier joint JSON remains unchanged as the contemporaneous snapshot from before full CI completed. Separate B04 execution-profile work is not qualified by this source record.

## Earlier joint snapshot

This directory records the **original common and audited GitHub Actions runs** for Runtime `b927111f0c2086d5c7a2ac2ff8b10b9d35732b1f` and Hepta `1775befa43cdb540e5083e4201cb906ad9ad28e8`. It does not alter the candidate source.

The original reports bind both repositories before and after execution to the same commits and trees. Common passes all 10 checks; audited passes all 18. Both report no cleanup errors. Both independently pass the original cold replay at the unchanged 180-second qualification limit and 3-second cleanup limit. The exact cold durations, report hashes, source bindings, stage outcomes and GitHub artifact references are retained in [qualification.json](qualification.json).

The audited run preserves the object-only control: native selfhost output matches the public CLI object and executes all 256 u8 inputs. It also exercises the operator-selected `selfhost-scalar-shared-v1` profile through actual stdio MCP and loopback OpenSSH. That shared profile makes 33 tool calls, binds the actual object and final shared-image bytes to five proof obligations, and retains the original independent proof result across replay. Evaluation and adoption return `E_HIA_EXECUTION_PROFILE`; execution of the generated shared program is not claimed by this integration.

The five retained SMT queries are byte-for-byte reconstructed from complete `hia_read` responses in the original audited artifact, with two identical complete reads per query. Their hashes and original solver results are in the JSON. This evidence-retention operation did not rerun the solver.

The original helper-contract gate passes 49 tests with all features and 49 without default features. Its exact job and original successful result lines are retained. **Complete Runtime exact-source and prospective-merge CI is still pending at this snapshot**; its run and job IDs are provided rather than treating the joint subset as full qualification.

Full original ZIP archives and reports remain in their linked GitHub Actions artifacts and the audit evidence directory. This small public snapshot contains source-bound summaries and actual SMT queries, not a fresh qualification of its own evidence-only commit. The older 677/890 fresh-Agent experiment is separate evidence and is not relabelled for this newer pair. No production profile was changed.
