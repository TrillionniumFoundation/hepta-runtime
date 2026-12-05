# Separate all-cost NDU qualification

This protocol is written before any all-cost quality evaluation. The sole model
candidate remains the frozen joint91 checkpoint; neither sign nor mean from the
new objective may select a replacement. Existing finite-closure receipts and
profiles retain their original scope.

## Fixed scientific inputs

- Parent implementation: Runtime PR395 at
  `fbb966b7ee599f58c47547a1c53159fbf7484fea`.
- Original trained fit53 checkpoint:
  `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`.
- Single candidate, 91 actual Q words changed:
  `1baf14262fae5adb2bfdbfe4e8dca6332492b644612ac4f97cf29fd1b6ed1ead`.
- Independent fixed benchmark-physics / TRAIN-calibrated-decoder packet:
  `776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7`.
- All 64 original TRAIN worlds, in their already frozen ordinal order. Original
  native dual-profile result SHA256:
  `71fa3d4f2cf6638cdf159a0f0c9ade65f633e760d1ce024b593e9ea0d285f9c9`.
  Exact request/response paths, lengths and hashes come from that result, not
  guessed filenames. Every old request and graph is reauthenticated.
- No fresh64 or blind schedules, fitting, optimizer, gradient, target search,
  new draw, fee change, policy change, physical-table change or model adoption.

The stored table packet defines the qualified row-normalized fixed reference.
It is not an authenticated market law, a population decoder or a bit-exact
replication of the old training oracle.

## Mathematical acceptance domain

Let `S = 2^32`. Discount is exactly one; each represented native F64 successor
fee is nonnegative, at most one, and separately rounded ties-to-even into Q32.
Realized terminal atoms are `-S`, `0`, or `S`. The original unit-discount path
identity reduces utility to `max(-S, terminal - C - future_fee_sum)`.

The extra cost `C` is an evaluation coordinate. It is never inserted into native
State, the existing charge feature, either policy's network inputs, action
legality, transition probabilities, endpoint probability or environment law.
Native charge words already in State remain intact. The two actual policy
action maps are reconstructed once on the complete strict-tick state graph.
This is a fixed-policy theorem, not an optimizer over cost-dependent policies.

After division by S, a STOP path is `-1 + (S-C-F)_+/S`; a correct submission path
is `-1 + (2S-C-F)_+/S`. An incorrect submission has threshold zero, so its hinge
is identically zero for every nonnegative C and nonnegative F; omitting that
zero hinge loses no breakpoint. Correct-submission thresholds are retained even
if their conditional probability is zero, a conservative overapproximation.

For each native state, enumerate both policies' entire finite suffix sets of
`(terminal threshold, exact future fee sum)`. The common knot set includes 0,
2S and every positive `threshold - future_fee_sum`. Every native state receives
all of its own common knots, including states never reached by a selected root
policy. The kernel adds the selected baseline/candidate continuation queries
needed to evaluate these knots. Extra dependency queries are reported separately
from the common knots used for all-cost acceptance.

At each common knot, exact dyadic arithmetic computes baseline and candidate
value enclosures. Coupled differences use a common probability simplex for the
same action, and a common terminal endpoint variable when both actions terminate;
these enclosures are intersected with independent value subtraction. Probability
boxes are the already qualified native fixed-reference enclosures. Intersection
with [0,1] uses that probability premise, not a way to sanitize arbitrary inputs.

For each fixed admissible law the actual policy-value difference is affine on
every interval between consecutive common knots. If the rigorous lower bound
at both endpoints is nonnegative, that fixed-law affine function is nonnegative
throughout the interval. The theorem does **not** assert that interval extrema
are affine, or interpolate the minimizing law across C. At and above 2S both
utilities are exactly -1, so the difference is zero. Only this new profile may
merge that proved absorption class; old finite-closure costs remain distinct.

The scientific all-cost gate requires every common knot lower endpoint >= 0.
Any negative or unresolved knot prevents qualification, without early stopping
the 64-world cohort. Strict gain is a separate condition: the exact uniform
cohort root mean at C=0 must exceed the declared external edit fee plus the
minimum gain, both fixed at zero here. No strict improvement at every C or
all-state improvement after a positive one-time fee is claimed.

## Native and independent coverage

The new profile is
`hepta.joint-renewal.fit53-fixed-reference-all-cost-ndu-guard.v1`.
Three new production modules build the domain, evaluate it and aggregate the
cohort. Earlier finite-cost function bodies are unchanged. Reader and owner
source identities include all three new modules; the typed profile changes the
journal request identity. Existing owner publication/inverse mechanics are
reused without a new effect system.

The pre-existing size-only execution (H `1a244248ff3-e37d-cfdc`, result
`c201664010fac5eb0813177b51f792ccbda233d0961fe3940c36088508d0ccb6`)
did zero forward, optimizer, graph generation or value evaluation:

| Quantity | Fixed 64-world size |
| --- | ---: |
| Complete native states | 29,215 |
| Common comparison knots | 70,908 |
| Evaluation queries under the two fixed policies | 104,513 |
| Largest world evaluation-query count | 2,969 |
| Baseline suffix type/fee terms | 30,779 |
| Candidate suffix type/fee terms | 30,711 |

The production query caps stay 65,536 per world and 131,072 per request; suffix
terms have a separate 262,144-per-world cap. Every insertion checks deadline and
budget before allocation. A cap failure is an incomplete-coverage error, never
permission to omit a state, knot, suffix or query. Actual per-world query caps
must equal `min(65536, 131072 - prior_world_queries)`; no checker assumes an
unchanged cap for every position.

The Python checker independently uses memoized recursive suffix construction,
exact Fractions and exhaustive simplex vertices, rather than the Rust greedy
simplex optimizer. It reconstructs all suffix, knot, query-domain, query-value
and knot-value digests, all sign counts, C=0 roots and the first negative or
unresolved witness. C=0 root bands must also equal the prior finite-NDU result
exactly. A digest-only checksum of an agent's proposed PASS is insufficient.

## Qualification sequence and resource budget

1. Preserve synthetic-test failures and corrections. The first five Python
   tests had one fixture error: `S//3` is not the exact rational `S/3`; the
   returned dyadic was correct. Corrected exact raw-word and continuous-cost
   expectations both pass. No model was invoked.
2. Format and build the new standalone reader on ROG only after the parent's
   current blind batch ends. Use Rust1.95, nextest0.9.137, locked/offline packages,
   one CPU, 2GiB, nice19, one linker thread, at most 240 seconds. Save commands,
   streams, all compiler inputs, binary SHA, source identities and resource
   observations. This is not yet a full-runtime build qualification.
3. Freeze execution PLAN with the final formatter-produced source/binary hashes.
   Parent review precedes the first all-cost checkpoint quality execution.
4. Execute the complete fixed64 cohort as one bounded reader call, plus two
   pre-evaluation admission controls (wrong profile and wrong reference pin).
   The mathematical cutoff remains one shared30 seconds including graph build.
   Outer qualification: one CPU, 2GiB, nice19, at most180 seconds, independent
   proof budget at most90 seconds, and128MiB output cap with explicit reserved
   receipt space. No retry after an unknown dispatch.
5. Independently check all64 graphs and all exact values. A scientifically
   negative result is retained as a completed qualification with `qualified`
   false; it must not be silently relabeled as an infrastructure failure.
6. Full MCP owner validation, if subsequently run, is separate evidence with its
   own final binary/source identity. Reader success does not authorize effects
   or claim native publication/rollback. No live runtime is changed.

All original inputs, sources, candidate bytes and protocol bytes are reread
after execution. Cleanup owns only its own child process; primary failure and
cleanup failures are kept separately. Evidence is append-only and will be
published in a separate draft change, never overwrite the finite-NDU receipt.
