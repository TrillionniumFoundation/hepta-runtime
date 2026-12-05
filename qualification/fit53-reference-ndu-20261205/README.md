# Native fixed-reference cost-only NDU guard

This qualification adds a separately identified cost-only clipped-utility profile to the existing `weight_policy_semantic_roundtrip` owner. It closes a concrete gap: a weight edit that passes the linear-return guard can still reduce clipped NDU utility at individual states. The owner now checks the declared NDU objective against actual published candidate bytes, records the result, and restores the complete original artifact on both acceptance and rejection.

The production diff is based on PR390 commit `b814acc97ed2f4f2249b5a94dda516652bc5a0d4`. The earlier `PLAN.md` and execution plans retain their original parent identities; they are historical records, not rewritten descriptions of the final publication base. This remains a draft qualification. No installed service, active model pointer, training process or production policy was changed.

## Declared objective and environment

The new profile is `hepta.joint-renewal.fit53-fixed-reference-cost-only-ndu-guard.v1`. Its assumptions are checked in a separate native module:

- Q32 unit `S = 2^32`, discount exactly one, clipping range `[-S, S]`.
- Each actual native binary64 edge-fee word is separately rounded to Q32, using exact round-to-nearest, ties-to-even. Fees are nonnegative and at most one; accumulated costs use checked integers.
- Terminal submission outcomes are expanded into realized `-S` or `S` atoms before clipping. STOP has terminal outcome zero. For this domain only, the path utility is `max(-S, realized_terminal - cumulative_cost)`.
- Policy encoders retain their own unchanged checkpoint-local raw transition/decoder tables. Environment branch probabilities and terminal outcomes come from the independent pinned packet `776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7`.
- That packet defines separately row-normalized historical binary64 transition tables with the fixed TRAIN-calibrated decoder. It is a specified benchmark reference, not a proof of the continuous CTMC, population decoder or market law.

The cost-only path identity was independently checked against the original native NDU path implementation, source SHA256 `8f5b71cbbc217d4b07a0d4797944eedf5d3c3bd3884cd6fbcb304a48318102fb`, in the preceding private-ci qualification PR8012. This Runtime guard implements that qualified identity; it does not call or claim the complete production NDU evaluator. Units are dimensionless declared benchmark utility, not dollars. A one-time edit cost is a caller-declared external amount subtracted after expected clipped utility; it is not independently calibrated.

## Exact finite-domain verification

The native builder enumerates the complete positive-support causal state graph for each requested public schedule. Every state is seeded at extra cumulative cost zero. Closure follows **every legal continuation edge**, including edges neither compared policy selects. Distinct `(state, cost)` pairs remain distinct. The policy's existing `State.charges` feature remains in the state; the extra Q32 cost coordinate is an evaluation coordinate and is not substituted into the policy features.

The verifier uses exact dyadic integers and exact extrema over each probability interval box intersected with its simplex. Shared actions use the same row for the coupled difference; two terminal actions use the same endpoint distribution. Those bounds are intersected with independent fixed-policy value bounds. There is no epsilon, midpoint substitution, negative-value clamp or sign-based state omission. The independent Python implementation enumerates simplex vertices rather than copying the Rust greedy extremum implementation, and independently checks legal lexicographic score argmax, graph/fee/score digests, complete cost closure and every value digest. The separately pinned 100-digit Decimal implementation checks probabilities and the full causal BFS.

The gate requires nonnegative lower bounds at **every** augmented state and strictly positive declared cohort mean-net gain. A positive root or mean is insufficient. The original limits remain explicit: 20,000 native states per world, 131,072 native states per request, 65,536 augmented states per world, 131,072 augmented states per request, 1–128 schedules, a 3 MiB typed owner request and one shared 30-second proof deadline. Exceeding a limit rejects the request. No states are dropped to fit a budget.

## Actual checkpoint results

All comparisons retain the true trained checkpoint `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`. No weights were fitted, optimized or selected by this qualification.

| Frozen comparison | Coverage | Result |
|---|---:|---|
| Prior combined Q/B candidate on two previously disclosed schedules | 792 native / 5,219 augmented states | All-state NDU pass; mean gain `[0.35645472638752473, 0.35645472639196196]` |
| Derived Q candidate on those same schedules | 792 / 5,219 | Positive mean, but 43 negative augmented states; rejected |
| Previously linear-safe 79-word Q candidate on all 64 TRAIN schedules | 29,215 / 199,931 | Positive mean `[0.0068578431181602565, 0.006857843119201335]`, but **27 negative augmented states, including 8 at zero extra cost**; rejected |
| Previously frozen first fresh64 pair, combined Q/B | 579 / 3,753 | 269 negative augmented states; rejected |

The complete seven-case original comparison, two wrong-profile/reference controls, all 32 safe79 TRAIN pairs and both independent checks are retained. The safe79 negative worlds are ordinals 28, 31, 37 and 49. There were no new world draws, holdout-based selections or repeated model fits.

The first counterexample is world 28, state 57, extra cost zero. Its actual action change is **REPAIR → SUBMIT0**; REPAIR is a sensor-repair action, not the latent-state Reset operator. The exact realized-path decomposition contains six baseline and two candidate terminal atoms. Linear advantage is `[0.006701541256017689, 0.006701541260914253]`, while clipped NDU advantage is `[-0.052012845176961475, -0.05201284517230273]`. The baseline's loss clipping contributes approximately `0.0587143862934` of utility; the new immediate submission loses that benefit. Fee quantization changes the linear comparison by approximately `1.4e-10`, far too little to explain the sign reversal. See `safe79-train64/counterexample/RESULT.json` for all input words, paths and exact fractions.

## Actual native transaction qualification

The full Runtime CLI, rather than a mathematical stand-in, was built on an isolated pocket4 workspace. Its qualified binary is 125,827,928 bytes, SHA256 `f2785415f806b4c68bf94678026b8e42eb03ff0d16669332cd97570d2ad805d5`. The owner identity binds 27 named source files and is `85ad412d355ebed5767683da66705bfb1789a807145e5cef4a506ae0c07fe977`; it is deliberately distinct from the 13-source small-reader identity `6fcf62b29e6d1e45a95af1aa83b261af86c12f76e78d83b472de6e06e14d6a6d`.

Actual stdio job `1a2440062b7-e37d-cd1b` completed in 4.8482 seconds with **9 RPCs and 82 checks**. It discovered the registered tool, accepted the old two-world positive case, replayed the same completed request, rejected the positive-mean/local-loss case, and rejected safe79 on the preselected first bad TRAIN pair `[28,29]`. It also rejected a self-rebound incorrect reference packet, a wrong full-baseline artifact overlay, and an old profile combined with a new reference before effects in the two inspected owner stores.

Every evaluated roundtrip published the derived candidate through the existing artifact owner, read the actual bytes, ran the native guard, then inversed the whole artifact in the **same native owner**. The harness sent no separate `weight_artifact_patch` or `weight_artifact_restore` RPC. Complete source and restored artifact hashes, candidate network words, manifests, durable intent/completion records and replay semantic hashes were checked. Actual full-CLI quality JSON matched the prior small-reader quality on all three scientific cases. The child CLI exited normally and was reaped. The final source/input/binary readback also passed.

Cancellation retains the existing effect permit and durable journal while compensation is outstanding. The inherited transaction implementation was covered by five real process-kill recovery tests in the full library subset; this new scientific stdio run itself was not killed. Recovery remains explicit same-request reconciliation in the same implementation domain. There is no background, cross-version, production activation or live-incumbent adoption claim.

## Build and failure history

These are bounded, isolated CPU qualifications. The full CLI used the recorded dev/test profile: optimization zero, debug information disabled, no incremental compilation, no LTO, 256 codegen units, Rust 1.95.0 and `RUST_MIN_STACK=16777216`. This is not a claim that the normal fat-LTO release or complete repository suite passed.

| Run | Actual outcome and preservation |
|---|---|
| Small reader v3, `1a2439b5a98-e37d-c627` | 29 tests, Clippy and release build passed; previous source/Clippy failures retained. |
| Full owner v1, `1a243e06673-e37d-cb88` | 45/46 library tests passed; a stale policy-owner static fixture failed. Both Clippy variants passed. The actual discovered test count was 46, not the initial plan's estimate of 48. |
| Full owner v2, `1a243ed50e7-e37d-cc27` | Entire 33-test effect-owner module plus the selected core/transaction tests: **78/78 passed**, including the five real SIGKILL tests. Both external tests then failed on duplicated test-only source-identity entries. |
| v3 stage, `1a243f8260c-e37d-cc9d` | Source-copy verification refused a wrongly escaped inventory regex, before compilation or model execution. The corrected literal-name checker completed in `1a243f9b7fa-e37d-ccb4`. |
| Full owner v3, `1a243f9fb58-e37d-ccb7` | Format, external Clippy, complete CLI build and **2/2 actual external MCP regressions passed**. Only the external test file changed from v2; the 78 library tests are explicitly reused by full source-byte comparison, not reported as rerun. |
| Native stdio, `1a2440062b7-e37d-cd1b` | 9 RPC / 82 checks passed, actual candidate and inverse artifacts retained. |

The earlier PR390 fixture corrections are also preserved; the first correction accidentally changed the adjacent belief fixture and was subsequently repaired. This qualification selected the entire effect-owner module to prevent that mistake from escaping again.

The full build ran at one CPU, nice 19, 5 GiB cgroup memory limit, with explicit system memory/PSI admission and abort conditions. v3's peak child RSS was 2,814,348 KiB and minimum sampled system `MemAvailable` was 8,105,574,400 bytes. Complete samples and the earlier failed build costs remain in `pocket-owner/`. A cgroup limit is not evidence of zero shared-host impact; no claim is made that these builds caused or resolved the trainer's independent pressure hold. Bootstrap used task-local, checksum-verified dependencies and tooling.

## Evidence and reproducibility

`PRODUCTION_PATCH_MANIFEST.json` binds the nine production/test file changes relative to the exact PR390 parent. `CURRENT_LEDGER_PROJECTION.json` records the official current compatibility inventory update; historical ledger claims and references were left unchanged and were not newly reverified. The final 755-file compiler manifest and all three build records are in `pocket-owner/`.

`archives/full-owner-evidence.tar.xz` and its manifest retain 119 original files, 10,148,710 bytes: plans, source manifests, full build streams, stdio input bytes, transcript, candidate/restoration artifacts and durable journal records. The original files were rehashed after archive creation. Its SHA256 is `8d8d7542def541a3da1ca12d1209635c2ab84b5690bd960fdf5b9a81a522d05e`.

The scientific archive stores exact responses and content-addressed request strings plus the source-bound full-state audit graphs. Requests are reconstructed with their original compact sorted JSON serialization and checked against the actual original request SHA. Original gzip transport bytes remain in their frozen remote stores; the package does not confuse an equivalent decompressed request with the original gzip encoding. The evidence exporter is read-only with respect to scientific source/results. Its first two unsuccessful packaging attempts are preserved separately; they performed no model invocation.

Run `python3 qualification/fit53-reference-ndu-20261205/verify_package.py` to check the packaged identities, exact request reconstruction and original native artifact/inverse bytes without invoking a model. The recorded execution plans and harnesses describe actual historical runs with host-specific isolated paths. A new execution requires its own new isolated output directory and manifest; do not overwrite a historical result or rerun the recorded owner request against an unrelated store.

## Remaining scope

This profile certifies only the requested finite causal graphs and their complete legal cost closure. It does not establish all real nonnegative extra-cost values, unrequested schedules, blind-test generalization, arbitrary market dynamics, optimal weight edits or general NDU. An all-cost breakpoint theorem and a single-state post-processing curve are adjacent research evidence, not silently enabled native acceptance rules. The newly constructed joint linear/NDU candidate and any later owner qualification are separate frozen studies; their results are not used to rewrite the rejected safe79 experiment.
