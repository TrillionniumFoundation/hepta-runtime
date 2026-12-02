# Actual Laya ACT native profile qualification — 2026-12-02

The new [standalone Rust profile](../../../crates/laya-act-reachability-native/README.md) computes an exact-real reachability certificate from actual retained artifacts. It is stacked on PR285's exact source commit `5d00635a7e2ebac7b840bd242adaf6ea1180f499`. The Runtime owner/dispatcher and established native transaction schemas are unchanged.

## What was established

One native invocation admitted the complete mixed F16/F32 ACT slice, six-tensor current adapter, four-tensor parent and 42 complete feature files. It computed its own affine intervals, GELU enclosure, first-64 hidden norm caps and both ball-centre bounds. All 305 exact rational comparisons and all 42 integer caps agreed with an independent Python implementation. [RESULTS.json](RESULTS.json) records the outcomes and costs.

| Quantity | Original zero-ACT ball | Current-centred ball, conservative outer bound |
| --- | ---: | ---: |
| Radius used in proof | 0.00414 | 0.005523885 |
| Minimum remaining lower margin | 2454.94908407333 | 2450.44163223983 |
| Minimum necessary-radius / allowed-radius lower ratio | 182.837346115618 | 137.03156617465 |
| Rows with strictly positive bound | 42 / 42 | 42 / 42 |

The ratio uses a lower bound on the required effective radius and an upper bound on the allowed radius. A ratio above one therefore excludes an ACT-to-ESCALATE change in the declared family on the bound vectors. It does not prove all weight edits futile: PRICE predictions, wider supports, larger budgets, different representations and different backends are separate questions.

Six negative controls rejected injected caller proof values, a SHA mismatch, a false mask, wrong k/255, nonfinite stored weight and an unreviewed source identity. Eight synthetic Rust tests also cover exact subnormal decoding, overflow, malformed tensor extents, negative-margin abstention, zero denominators, and a case in which the original ball is proved while the current ball must abstain.

## Exact identities

| Item | SHA-256 |
| --- | --- |
| Final native binary | `bebc9504cd9467de329b4ef64c05e4b6834e279b352c9d6dd1cf9990c0b77d63` |
| Named source binding | `cc6a9e48365f6c7a60e0261e202ddd10b5b8b63c5b5c09a9e84703f29fa45ba5` |
| Complete 4,781,351-byte request | `8a267967ddeaf23e3630c999b113f114b99acf6aa80de44cbf062add85138ce0` |
| Frozen qualification protocol v2 | `e1f1ff4de79515b4037f82f72910c8df7e36bc06422ce61d0f8a1095a7b2e6fe` |
| Complete actual response | `02da61ad4048c3fa80dc1c8ba5f81ced44e07ce5e1db39dddb8577f1243dc22b` |
| Actual ACT head slice | `e8ccde9e74a53e82d4200d6baee49944e25581ce22185f69c9f7e946dc1f4617` |
| Current six-tensor adapter | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| Parent four-tensor adapter | `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` |

[REQUEST_RECOVERY.json](REQUEST_RECOVERY.json) lists all ordered feature and reviewed source identities. Checkpoints, private source witness text, feature payloads and the complete row report are not included in this public packet.

## Cost and preparation recovery

| Measured group | Child CPU | Wall |
| --- | ---: | ---: |
| One actual complete native proof | 0.057741 s | 0.058447738 s |
| All seven native invocations, including six admission controls | 0.099601 s | Sum recorded per invocation |
| Whole qualification harness, including those seven children | 0.247546 s | 0.264678710 s |
| Independent reference recovery process | 0.425679 s | 0.464374441 s |
| Format / lock / tests / Clippy / release / final binding phases | 91.517523 s | 94.758770 s summed phase wall |

The nested native times are included in the qualification-harness cost and must not be added again. The three top-level measured groups total 92.190748 child CPU seconds. These totals exclude network transfers, human review, remote orchestration and GitHub CI. [COSTS.json](COSTS.json), [BUILD_v1.json](BUILD_v1.json) and [FINAL_BUILD_v1.json](FINAL_BUILD_v1.json) preserve the scopes.

The build used a new isolated target, one build/test thread, an existing installed Rust 1.95.0 toolchain and registry cache, and offline locked dependencies. No external dependency versions changed. Eight tests passed with all-features and with no-default-features; Clippy passed for both configurations. Only the named manifest binding changed between the tested Rust sources and the final release. The actual final executable's manifest identity was checked by the harness. A separate, path-scoped workflow now covers this standalone crate; this packet does not borrow whole-Runtime qualification.

A scratch reset happened after source/binary qualification and before the first actual native proof. Remote source, executable and logs survived. The complete request was reconstructed from original artifacts and matched its original full SHA and length. The two old Python result files did not survive. [recover_reference.py](recover_reference.py) therefore performs an explicitly new exact computation, without importing a model or evaluating floating GELU/erf. It passed six preserved exact scalar checks. Its two new result identities are:

- Base reference: `a35ef39b03f9c09b947ff96af4eb3c290633e61dfd409b9a06d0aada0e316c43`.
- Current reference: `8fa6a2a0e55c56bebea4a92576d2b4967ee0aef4e69073a45fadc5dbc57243d2`.

The new files are not represented as the old outputs. Independent review checked the interval directions, real-GELU enclosure, exact norm ceilings and both radius/ratio directions; [REFERENCE_REVIEW.json](REFERENCE_REVIEW.json) records its narrower scope. The Python parser is a reference reader of pinned files, not untrusted-input admission.

## Replay

[qualify_actual.py](qualify_actual.py) freezes comparisons and negative controls in [PROTOCOL_v2.json](PROTOCOL_v2.json). It does not call the Python model or Python proof. It starts the native verifier once on the actual request, then compares the returned exact rationals to independently recorded references.

A complete actual replay requires the authorized private packet and the pinned binary, or a separately identified rebuild. The public Rust tests and source can be run without private artifacts. Do not silently substitute a rebuilt executable under the recorded binary SHA, replay an already existing output directory, or call a new preparation an independent holdout.

## Limits

All 42 vectors were already examined. The theorem is for real GELU and real effective-matrix Frobenius balls with P64 support and k=7. It does not certify arbitrary F32 execution, two-stage factor gauges, full 321M backbone inference, new holdout performance, current MCP deployment, PRICE invariance or financial return. Actual proof work includes 8,268,288 fixed affine products, 64,512 confidence interval products and 10,752 hidden intervals; no backbone/float-head forward, gradient, optimizer step, DP or parameter edit occurred.
