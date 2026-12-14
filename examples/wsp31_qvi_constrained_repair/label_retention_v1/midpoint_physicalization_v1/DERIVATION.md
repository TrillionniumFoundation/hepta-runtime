# One fixed midpoint: physical encoding and unchanged quality gates

## Fixed candidate

This phase uses exactly the rational midpoint already certified in the retained-ray result. It does not search for another lambda, direction, target, parent or solver point. The old LP outcome remains REACHABILITY_UNRESOLVED; the ray certificate is separate retained-evidence arithmetic.

For each physical head coordinate, compute the exact rational value theta_k + lambda delta_k. Every changed word is converted to nearest-even F64. An unchanged direction word is copied bitwise. The implementation verifies nearest distance against both adjacent finite F64 values, and verifies an even least significant significand bit in a halfway case. The 806-byte prefix is copied unchanged, leaving the 90-word head as the only editable region.

The candidate is written once, read back, decoded with the original format and roundtripped. Every subsequent exact constraint uses Fraction(new encoded word) minus Fraction(original word), never the ideal ray displacement.

## Exact admission before scoring

The actual encoded displacement is checked against the original 61128 R comparisons, nine E comparisons at tau=2^-20, and all 90 coordinate box bounds. The exact first-max rule is included: lower class competitors require positive R margins, higher competitors allow zero. There is no epsilon.

A failed encoded condition rejects this candidate before cached scoring. Failure rows and the actual 90-word displacement are retained privately. Passing this stage proves the specified exact-affine encoded conditions on the retained features; it does not yet establish machine quality or original-oracle equivalence.

## One cached-head rejection screen

The bound anchored baseline and selection are reused. No new baseline forward occurs. The original source loader verifies the original train-only 7494 rows and split, and retains its two public-parent metadata decodes; only the anchored cached baseline is decoded for scoring. Raw private baseline arrays are not decoded.

The candidate readout is computed on retained features in the same fit/development order and the same 64-row batch sizes as the original oracle. This makes exactly 118 cached-head matrix products for 7494 rows. It is recorded separately from full-model oracle calls. The frozen full_forward.scores expression computes the two split score arrays.

The same frozen quality_gate.machine_gate is used. Primary acceptance still requires original protected labels, R per-row CE nonincrease, correction of original E row 0, the split correct-count bounds, and each split's mean CE and Brier nonincrease. The R per-row Brier condition remains a separately reported secondary gate; it does not choose a new candidate. All comparisons retain epsilon zero.

Copied features in the cached packet are identical by construction. That fact is not reported as observed physical-forward validation. The cache is a rejection screen only. A failed primary condition retains the parent and stops. All negative row lists and old/new CE/Brier arrays are preserved privately, including secondary failures.

## Conditional original forward

Only after both encoded geometry and all cached primary conditions pass may the original oracle run once on the same encoded candidate. The maximum is 118 batches and 7494 examples, with the unchanged original train-only source, split, batch order, spacing and age cells. The old physical law checks remain unchanged. Actual feature words, labels and loss gates are then independently checked against the retained baseline.

There is no production parameter write. A candidate can be retained as a private research artifact only if the actual primary gate passes. Any quality failure, error or deadline keeps the original parent. No second encoding, scale search, optimizer, new baseline, test input or automatic retry is available.

## Resources, provenance and costs

The existing ROG interpreter, NumPy/SciPy metadata, qualified HiGHS core identity and observed NumPy/BLAS/libpython binaries are pinned. No solver module or Torch is imported. The original Kaggle request remains retired; its owner record is checked without a cloud call.

All 67 frozen source/evidence files, 14 existing public inputs and four original private-file identities are checked. No input download or new dataset is permitted. The profile is the existing one, and no qualification experiment is repeated.

The runner reports identity-read time, original input/cached-array read time, encoding time, exact serialized-constraint time, cached-head/loss time and conditional full-forward time separately. It distinguishes cached matrix-product rows from original-oracle rows. Baseline metric reductions and parameter decodes are explicitly recorded as reads/metadata work.

Limits are one CPU and 4 GiB; the pre-forward phase is bounded by 120 seconds, the conditional full forward by 780 seconds, the overall inner work by 900 seconds and the host job by 960 seconds. Completed or rejected work exits immediately. Unknown execution is observed only under its original job/key.

No minimum-norm, full-166-word repair, unseen-quality or global NDU-optimality claim follows from this phase.
