# Root independent verification of WSP35

The root re-read the complete 1,387,641-byte private evidence archive and the bound 440,923-byte WSP30 snapshot with the Python standard library. No producer audit module, NumPy, SciPy, model, solver or native verifier was imported.

## What was independently checked

All 20 archive members, CRCs, both manifests and COMPLETE links matched. The audit decoded exactly eight snapshot arrays: two H matrices, two masks and four terminal-reward arrays. It bound all 1,004 state records and labels to those stored arrays and original graphs, and the original physical 49-word B row to the SHA-bound mother checkpoint.

The new beta was reconstructed from its little-endian F64 bytes and compared with the returned numerical words and exact Fraction representation. Every signed margin was recomputed; every stored witness and digest matched. The unit-box LP dual was rebuilt from clipped original numerical marginals, exactly normalized, and its 49 stationarity coordinates and support-function upper bound were recomputed. The positive primal and finite-box dual gap both match.

| Direction | Learned-law negatives | Independent-law negatives |
| --- | ---: | ---: |
| Original B | 188 | 161 |
| Returned fixed B35 | 73 | 0 |

The positive independent-law margin is at least 0.0011360619978435106 on all 1,004 states. The exact finite-box upper-minus-lower gap is approximately 2.7327457142085714e-15. These are exact-rational certificates on stored inputs, not numerical solver tolerances. The new learned-law count was directly recomputed and equals the 73 opposite-label states.

## Material limits

All 49 B words differ. The exact stored-word infinity-norm change is approximately 1.164987458912365 and its Frobenius norm approximately 5.412720339334395. The unit box constrains beta itself for a capacity problem; it is not a small-edit trust region around the mother checkpoint. The result therefore does not prove a useful repair exists under an arbitrary small physical edit budget.

The audit checks affine capacity on current stored H. It does not execute the serialized candidate, prove sigmoid/argmax behavior, measure calibration or full policy value, test a new holdout, or establish trading profit. The fixed four-arm A/Q26/B35/Q26+B35 experiment is a separate next step.

## Audit execution and retained failure

The first root audit source had a missing closing parenthesis. Operator job 1a275a82c8f-10ced-1a6fc exited 1 at compile, before invoking the audit, creating its ATTEMPT, or reading any archive/model. That source and failure receipt are retained.

A minimal syntax fix and distinct output/key produced the actual audit in job 1a275a97d4d-10ced-1a718, which succeeded with exit 0. Recorded audit wall time is 0.5492610239889473 seconds. It made zero new model forwards, hidden recomputations, solver/native calls or parameter writes. Its result is 3,639 bytes, SHA256 f4131ca17fd82ac232ac6d4f0f14ae2ca42b3ce6cfb4b333c8243608a0b7e188.

This independent audit does not resolve the historical original WSP35 transport uncertainty or reduce its possible LP consumption. The separate recovery's scientific cost and the original unknown remain as published.
