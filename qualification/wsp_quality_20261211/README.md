# Independent quality veto for isolated adapter contests

This Linux research module adds a **necessary** quality gate to the isolated
weight owner. It does not expose a command, MCP operation, model grant, signer
or trading path. No accepted production evidence ships here.

The trusted host freezes the entire contest before outcomes: exact parent,
base and surrounding model semantics, each staged owner transition, protocol,
panel, ordered label slots, evaluator program, costs and thresholds. The host
must bind the actual ordered tokens, serialization, kernel and numeric
environment as part of that closure, not just a semantic JSON digest. The
independent verifier must authenticate this exact contest, panel, measurement
provenance, independence, freeze timing, validity and exposure status on every
use. The library checks structure, hashes, slots, finite scores and interval
consistency. It cannot reconstruct the experiment from summaries or replace
its independent evaluator. A caller-supplied digest or boolean is not a grant.

The profile requires five separately frozen reference arms (exact parent,
prior-only, shifted labels, GD, Adam). Distinct names must identify distinct adapter bytes. All candidates are
adapter-only edits of
the same predecessor under the same evaluation context. For each candidate:

* Veto a post-outcome plan, exposed panel, absent or invalid evidence, failed
  stored-radius or archived affine bound, and failed or unknown current kernel
  protection. Passing an archived affine check alone is insufficient.
* Require **strictly lower NLL** against every control on identical ordered
  labeled slots. Require a **strictly positive lower bound** for every paired
  utility difference using the same missing-outcome assignments and scheduled
  exposure. Neither midpoint differences nor unpaired estimates suffice.
* Maximize the worst paired lower bound among survivors, then minimize NLL,
  then use lexical ID. Neither more candidates nor missing controls relax the
  rule. A 1e-12 arithmetic tolerance checks only that aggregate paired intervals
  are inside the marginal envelope; admission uses no tolerance.

`assess_quality` nominates, it does not publish. Under the actual owner's CAS,
`QualityGatedAuthority` recomputes the complete contest, checks the exact staged
binding, and calls a separate current `WeightEvaluationAuthority` only for
the winner. Both verifiers see the same opaque receipt; a real host may use
the separately qualified VerifiedSelfEvolution bridge and must implement its
full frozen-plan and final-use contracts. No accepting default is provided.
A quality veto records a local rejection audit, never a signed evaluation.
Malformed panels or failed final-use verification return an error without
moving the owner. A post-install rollback still needs fresh independent
regression evidence and current authorization for the exact predecessor.
Interrupted pointer publication follows the owner's journal recovery rules.

## Frozen historical negative qualification

Input SHA-256:
`14896b90eeff7561046e5e7e8a22153d7f7559ce14cdec26c1266fa8623d6b24`.
The driver verifies the actual original parent and original direct1 adapter
bytes. The six historical arms use raw seven-way forecasts, their own mean-Q
packet and 0.1 bp extra fee. This is **not** the new nested path objective, the
rank-reduced proposal or its shrunk F32 materialization. Existing scores and
guards are replayed, not recomputed by reloading the 643 MB base. The other
controls are pinned identities and scores, not locally loaded adapter bytes.
Historical context fields identify the supplied research artifacts, not an
attestation of a complete production model loader.

| UTC day | labeled / scheduled | NLL vetoes / 5 | paired lower vetoes / 5 | owner |
| --- | ---: | ---: | ---: | --- |
| 2026-12-07 | 6 / 40 | 3 | 5 | Rejected |
| 2026-12-08 | 6 / 40 | 3 | 4 | Rejected |
| 2026-12-09 | 15 / 40 | 3 | 3 | Rejected |
| 2026-12-10 | 25 / 40 | 4 | 5 | Rejected |

Each day also fails all six non-score conditions: historical exposure,
post-outcome plan, no independent receipt, strict 0.42 represented radius,
1e-6 archived affine guard and missing physical kernel assurance. The driver
asserts that final-use is never invoked, the rejection outcome is retained,
and the original isolated snapshot and bytes remain exact. These are four
separate descriptive decisions. No independence, confidence interval or live
improvement follows from them.

## Reproduction

From this directory with Rust 1.95.0, use `cargo test --locked` and
`cargo clippy --all-targets --locked -- -D warnings`. The five synthetic tests
exercise deterministic selection, prior and unknown-outcome vetoes, invalid or
substituted evidence, final-use denial, exact predecessor rollback at a fresh
epoch, and interrupted publication recovery. Their accepting authorities bind
only the exact synthetic test fixtures, and are never compiled into the library
or historical driver.

To replay the four negative decisions, supply the exact private JSON and the
existing private directory containing `parent_adapter.safetensors` and
`direct1.safetensors` to `cargo run --locked -- INPUT.json FIXTURE_DIR`.
No raw vectors, weights, private scores, credentials or real grants are in
this change. See `evidence/real_negative_summary.json` for each actual veto and
the retained owner transaction and audit digests.

## Raw-row replay of the same four negative decisions

The optional third argument to the driver enables a separate historical
replay from individual rows. The two-argument summary mode remains available.
Use `cargo run --locked -- INPUT.json FIXTURE_DIR FROZEN_ROW_DIR`. In row
mode, `FROZEN_ROW_DIR/manifest.json` must have SHA-256
`dfdfe34b1bb38ad227d1f36cb50fc38c5ce0e9930edcb51b8d8ff856ab8f8c11`.
It pins 38 private inputs. The manifest in `evidence/row_replay` contains only
relative filenames and hashes. The private files are deliberately absent.

The driver verifies original prediction/input/protocol seals, label and
execution receipt links, protocol arm identities and ordered slot alignment.
A prediction frozen before label computation does not imply this later
quality plan was frozen prospectively. The chronological and independence vetoes
therefore still apply. This is a negative replay from archived tensors, not a
new full-model forward pass, an independent signature, or a fresh market test.

* Decode each relevant little-endian F32 output row, reduce the seven PRICE
  logits in order, and check every labeled NLL, Brier score and argmax against
  the original cases. Neither the ACT channels nor a calibrated head are used.
* Recover input spread from the final bid/ask and reference price as an
  integer ratio. Recompute the raw mean-Q continuation separately for each
  arm from the fresh 32-row fit logits, archived fit spreads, 0.1 bp fee,
  discount 15/16, clip ±4, two actions per four-slot hour, and WAIT-first
  ties. Compare every action, including unavailable inputs, to the archive.
* Reconstruct observed execution returns and costs from pinned integer quote
  pairs. Unknown execution payoffs remain unknown. Recompute ten hourly
  marginal and paired intervals for every day. Equal actions share a payoff:
  monotone 1-Lipschitz clipping restricts their difference to the hull of zero
  and the input difference, intersected with the marginal envelope. This is
  the historical binary64 relaxation; no directed-rounding certificate or
  exact joint extremum is claimed.
* Fail on any action, argmax or strict comparison reversal. A 1e-11 replay
  tolerance applies only to numeric cross-checks, never to eligibility.
  The scores entering the existing owner gate are the values rebuilt from
  rows. Model geometry, hardware guard and exposure still require independent
  evidence. Authentication of the source archive, actual model loader,
  executable and observation process belongs to the host.

The 160 scheduled slots contained 58 valid inputs, 52 labels and 60 valid
execution quote pairs. All 312 arm-label predictions and 960 planned actions
match the Python records. There are 108 actions with quotes and five with
missing outcomes. Maximum absolute differences are zero for per-case NLL and
all marginal and paired bounds, 2.23e-16 or less for Brier, and 4.45e-16 or
less for mean NLL. No strict comparison changes. The four veto lists persist
under fresh row-bound owner transactions. Neither original tick-file decoding
nor physical model inference is repeated. The summary-only regression output
remains byte-identical to the preceding release.

The first all-feature native clippy check requested replacing a manual
inclusive cost range with `RangeInclusive::contains`. Its original log is
retained. Replay and gates were rerun because the program identity binds the
source. Two new synthetic tests cover common missing-payoff cancellation,
a positive perturbation below the numerical replay tolerance that reverses
a strict inequality, and substitutions in logits, actions, labels, scores,
fit values and observations. Five owner-selection tests also pass.

## Conditional fixed-panel top-1 geometry

`hepta_runtime::weight_laya_basis::top1_geometry::verify_fixed_top1` uses
the existing rank-one adapter parser and exact integer arithmetic. The
qualification binary is available as
`cargo run --locked --bin top1_geometry -- GEOMETRY_DIR RAW_ROW_DIR PARENT.safetensors`.
The trusted study runner must authenticate the entire plan,
the pinned parent and base, frozen preprocessing, order of actual input tokens,
hidden vectors, scores, the 14 guard rows and the arithmetic assumptions.
This calculation neither attests the hardware nor controls a scheduler.

A training attempt can be ruled out only for a study whose sole success
criterion is a strict increase in the number of correct top-1 predictions on
these same labeled rows. The only allowed change is the final A factor,
yielding a common effective vector d with Euclidean norm at most 4.2.
The base, the hidden vectors and B are fixed. Each of the 14 raw guard scores
must move by at most 0.000001 in total. Unknown arithmetic, other edits, a
mixed objective, altered identities and malformed evidence fail. An
inconclusive result does not establish that a repair exists. The function
does not waive an economic, utility, calibration or forward evaluation and
does not grant model, publication or trade authority.

For a parent winner w and challenger c, let q = h_c − h_w and gap = z_w − z_c.
Let G be the 14-by-768 guard matrix. Suppose the observed score change differs
from its affine prediction by at most e on every panel and guard coordinate.
Then the vector Gd has infinity norm at most 0.000001 + e. For any signed
lambda, the post-edit parent-over-challenger score gap is bounded below by

```text
gap − 4.2 ||q − Gᵀlambda||₂ − 0.000001 ||lambda||₁ − (2 + ||lambda||₁) e.
```

Every binary32 word is decoded directly to an integer in units of 2^-149.
The supplied signed dual numerators use denominator 2^36. The verifier
rebuilds the residual and its squared norm. Integer square root plus one
gives the conservative norm numerator used by the Python proof. The final
test compares signed integers with a common positive denominator
2^149 × 2^36 × 1,000,000. Only a strictly positive margin excludes a
challenger. Only exclusion of the correct class on every currently wrong
labeled row establishes that a strict top-1 increase is impossible. Other
classes can still exchange places.

The ideal profile assumes exact affine changes. The conditional native
profile uses e = 0.015153. Each F32 dot-product term must be used exactly
once, with no more than 772 correctly rounded operations on a path including
B and final addition, the same frozen base scalar, no overflow or reduced
precision, and absolute underflow contribution at most 2^-80 per score.
The verifier checks parent A norm at most 0.3, 0.0009 < B < 0.001, hidden
norm at most 76 and absolute parent score at most 5. Its rational backend
check bounds g = 772 / (2^24 − 772), t = 2^-80,
C = (5 + (1+g) × 76 × 0.0003 + t)/(1−g), and verifies
g × (2C + 76 × (4.2 + 0.0006)) + 2t ≤ 0.015153 by cross-multiplication.
A different numerical backend requires its own evidence.

### Frozen four-day result

The driver checks all ordered labels and parent PRICE bytes against the
preceding row-replay archive, including the six unlabeled inputs. The first
32 fit rows are excluded from evaluation. The 58 remaining inputs contain
52 labels, of which three were originally correct. Candidate dual vectors
are checked for all 348 winner/challenger pairs. No fitting is performed.

| Score error | Excluded pairs | Fixed winners | Wrong labels blocked | Smallest lower margin on wrong rows |
| --- | ---: | ---: | ---: | ---: |
| 0 | 338 / 348 | 49 / 58 | 49 / 49 | 0.14491111483004818 |
| 0.015153 | 327 / 348 | 41 / 58 | 49 / 49 | 0.04866954352003395 |

The exact integer numerators and denominators are compared to a separate
Python Fraction recomputation. Evidence under `evidence/top1_geometry`
contains aggregate reports and input digests. Private activations, logits,
multipliers, labels and adapter bytes are omitted. A synthetic regression
checks both signs of a useful dual, a vacuous zero dual, equality, unsupported
goals and arithmetic, stale model identity, nonfinite inputs, envelope
violations, incomplete dimensions, tied winners and duplicated challengers.
