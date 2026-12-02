# Original4324 single-row research calculator

## Status and authority

This is an isolated source implementation for a fixed research family, based on
commit `1eaaf500e4cbe026ad17dbe411c2ae59ba6ed414`. It adds no MCP tool, artifact
owner, active model pointer or production effect. Its explicit input vectors and
scores are **external planning data**, not authenticated States, causal feature
proofs, teacher targets or policy noninferiority evidence.

The complete original4324 policy guard must separately encode the original and
candidate checkpoints from their public worlds, validate every state and restore
the original artifact through its existing owner. A partial calculator result
cannot be promoted to a guard verdict.

No model evaluation, build qualification or test execution is claimed by this
source draft. The exact binary, compiler profile, linked libraries and floating
environment must be recorded before any scientific use.

## Fixed coefficient family

Choose exactly one hidden row j of the existing 85→48 tanh→4 network. Set its
85 weights to positive zero except weight83=2 and its bias to -1. Set Belief
weights to positive zero except coefficient j=2, and Belief bias to positive
zero. All other body rows and all three Q weight vectors remain unchanged.
For the one shared beta in [-1/8,1/8], serialize each Q bias using the actual
binary64 addition old_bias+beta.

There are at most138 changed words:86 body,49 Belief,3 Q bias. Differences in
zero sign count as changed words. This is the original architecture, with no
new head and no decoder modification. It does not reclaim a proven unused unit.

The original arithmetic functions are reused from the parent module:
85-term hidden dot, separate bias, tanh;48-term head dot, separate bias;
the original clamped sigmoid and six scores; strict-greater first-index winner.
No BLAS, mul_add, previous-score plus rank-one delta, or ideal tanh-to-sigmoid
identity replaces those operations.

## Three externally sealed phases

The example accepts absolute SPEC_JSON and INPUT_JSONL paths. The spec binds
the complete checkpoint SHA, input SHA, declared trace-manifest SHA, phase,
cardinality and compiled source identity. The existing recursive unique-JSON
parser rejects duplicate members in the spec, checkpoint and every input row.
Each record has the public SHA and
the original State SHA; duplicate pairs are rejected. Float words have one
lowercase little-endian hexadecimal spelling.

1. **hidden**: one actual common hidden value per captured bank7. This phase
   uses no selected row and evaluates no head. Omitted finite features multiply
   positive-zero weights; nearest-even plus the positive-zero fold start makes
   their zero-product signs immaterial. Full forward parity remains required.
2. **readouts**: the one already-selected row, beta=0. Every record recomputes
   all four baseline readouts and all four candidate readouts, then the original
   sigmoid/decoder. Baseline head/score word mismatches are counted and all rows
   continue; they block subsequent qualification in the study protocol.
3. **bias**: the one already-selected beta, using captured candidate Q dot
   words and candidate Belief logit. Only three bias additions and one original
   sigmoid are evaluated per row, with no second dot or hidden evaluation.

The helper does not choose the row or beta, optimize an objective, create a
checkpoint, calculate a value graph or authorize an effect. The exact norm and
interval-selection study separately validates the allowed inputs and one-point
algorithm. Even malformed caller data cannot become a production PASS here.

## Counters and budgets

The helper records requested/returned hidden dot, tanh, head dot and sigmoid
counts, plus actual hidden/head/parameter bias additions. A family is admitted
once per phase, so readout/bias phases each count exactly three parameter bias
additions if admission succeeds.

For N states a successful three-phase plan uses N hidden dots, N tanh, 8N head
folds, 3N sigmoids, 11N head-bias additions and6 parameter-bias additions.
The eight readout folds include four explicit baseline parity checks; they are
not omitted from the cost accounting. There are zero complete body encodes.
Influence bounds, interval arithmetic, graph work and final guard encodes are
additional work, recorded by the external study.

Limits are65,536 rows,4MiB spec,128MiB input/output,4,096 bytes per input row
and a cooperative60s process deadline including file read/admission. The outer
study enforces its own resource budgets and process-group cleanup. The example
retains a bounded structured failure prefix and nonzero exit on incomplete
calculation. Output failure may prevent the final record; the outer requested
receipt and process output remain authoritative. Input checks before admission
do not create a helper result. Admission failure reports zero neural calls and
a conservative upper bound of three parameter-bias additions.

An output with baseline word mismatch is a completed calculation with the
distinct status PARTIAL_CALCULATION_COMPLETE_BASELINE_MISMATCH, never a
successful word-parity result. No partial status proves model quality.

## Meaningful synthetic controls

Sibling tests compare the sparse85-term inserted row against a full finite
input; compare both readout paths with a complete synthetic edited body; retain
both zero signs and subnormal words; reject invalid wire/geometry; preserve
counts on overflow; and exhibit a beta-induced first-index tie collapse.
They are synthetic primitive controls, not private-model experiments.

## Remaining scientific gates

The original128 current-native traces must include bank9, H49, original heads
and scores, complete State identity, all action branches and normalized endpoint
Bands. Old traces without bank7 cannot be silently supplemented. The current
source/binary/libraries and every source/data SHA must be frozen before use.

The study then makes one row choice and one represented beta point under its
predeclared algorithm. Complete original/candidate encodes must agree with the
captured baseline and partial words, preserve the47 other hidden words, satisfy
the legal-Q displacement cap, and pass all-state normalized Delta and strict
pooled-gain gates. A failed row, point or quality gate is retained without a
second row, kappa, margin, endpoint or outcome-triggered retry.

The shared old/new decision count and NDU price are not assumed equal merely
because the architecture is unchanged. Absent authenticated prices/context,
the cost result remains Unpriced.


## Independent complete-body qualification entry

The companion `weight-original4324-research` accepts an explicit runtime config and a
strict typed request: `audit` with the original full-network Params and an exact
replay implementation identity, or `guard` delegated to the existing4324 owner.
The audit accepts exactly one normalized public world with Plan operation,
authenticates the complete original overlay and both checkpoint identities/radius,
and regenerates every causal State internally. It does not accept the partial
helper's hidden values, scores, State graph or proposed PASS.

The existing policy node generator evaluates both original and candidate bodies.
The new retention branch only exports their actual H49/head4/score6 words, the
unchanged physical bank9, legal masks/actions, source-normalized endpoint Bands
and existing internal branches/fee words. It performs no extra sigmoid or head
calculation merely for serialization. This is 2N full bodies and 8N full head
folds in addition to partial planning. The separate pooled owner runs both
checkpoints again: total full qualification cap4N bodies and16N head folds.
Together with partial8N folds the complete planned cap is24N folds. Native audit
and guard failures retain reserved upper counts when no completed summary exists.

The complete replay extends no MCP result limit, accepts no program source, and
publishes no artifact. Only the unchanged native full-network owner publishes a
candidate and canonical inverse. Both are isolated; no serving pointer changes.
