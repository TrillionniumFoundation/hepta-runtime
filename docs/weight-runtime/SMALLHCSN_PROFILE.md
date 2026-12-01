# Native SmallHCSN restricted profile

This isolated example computes the complete six-tick body from raw sequences and
an actual canonical Safetensors artifact. It uses the repository's existing
`anyhow`, `serde`, `serde_json` and `sha2` dependencies. No new dependency or
Python call is involved in native evaluation.

Install `weight-smallhcsn-research.rs` as a repository example. Install the six
other Rust files under `examples/native_smallhcsn_profile/`. Build and test using
the repository's approved commands/CI. The example takes seven positional
arguments, each path absolute:

```
weight-smallhcsn-research PROFILE_JSON PROFILE_SHA ARTIFACT ARTIFACT_SHA RAW_INPUT INPUT_SHA NEW_OUTPUT
```

The profile is an external, explicitly hashed manifest. Its declarations bind
the exact header, tensor shapes, immutable tensor bytes, input and source names.
They do not establish model semantics by themselves. A separate finite
differential qualification receipt must identify the producer and measured
errors. Actual checkpoint pins, raw inputs and experiment-specific reference
outputs belong in the private qualification evidence, not public source code.

Supported configuration is explicit and deliberately narrow: eight neurons,
six active bins, three refractory phases and one unused state; mixed F32 learned
arithmetic/F64 physical operators; QVI boundaries; centered boundary-only
messages; four receiving neurons with five features each. Centering subtracts
the fixed nominal boundary from the old boundary message. It is unrelated to
population normalization. Other modes, shapes and immutable body changes fail
closed. This version admits only readout-weight differences from the committed
body; the separate readout bias remains committed.

The physical body performs boundary-root bisection, remapping across the changed
boundary, marked-state writes, repeated-reset CTMC propagation, first-passage
probability and discounted reward resolvent calculations. The exponential uses
the degree-13 scaling/squaring method of [Higham (2005)](https://eprints.maths.manchester.ac.uk/634/1/high05e.pdf)
with partial-pivot linear solves. Physical mass, nonnegativity, mark dominance
and first-passage/event-count bounds are checked at every tick. There is no
post-hoc renormalization or repair of an invalid state.

## Physical feature provenance in native sender transactions

The fixed profile has one lower-boundary event. Its first-hit feature means at
least one such event during the current tick of length 0.48, including an event
caused by the moving-boundary remap. It is not the lifetime probability of a
first event over all six ticks. The killed event generator produces that
probability; the full reset generator separately produces the expected event
count, which is divided by the tick duration to obtain the event-count rate.
Three refractory phases at rate 15 precede linear deposition at the absolute
reset location. Neither raw head is certified as a Call or Put probability.

The physical producer now emits an internal, non-deserializable witness before
packing the five positional receiver features. It records each role's exact
F32 bits. The complete evaluator retains those witnesses with the actual
artifact, profile, raw-input and compiled-evaluator SHA256 identities and each
query/choice/receiver origin. Final emitted features must originate at tick 5
with the operator refreshed at tick 4. The public pure evaluator also rejects
an `Inputs` instance decoded from bytes other than the model's bound raw input.

The existing sender transaction verifies this evidence again before recording
a completed candidate evaluation. Its receipt includes `feature_semantics`;
the original journal, candidate publication, compensation and fresh restored
evaluation remain the sole lifecycle. A role mismatch makes the candidate
unqualified and follows the existing exact inverse. Old journal records remain
readable for inverse recovery, but records without the new witness cannot gain
this additional quality qualification. The `HCSNOUT1` byte layout is unchanged.

This proves correspondence to the fixed native producer and bound bytes. It is
not an independent proof of that producer's mathematical correctness, upstream
checkpoint provenance, target truth, a two-boundary first-exit law or general
model improvement. The serialized receipt cannot be supplied back as an
authority token. In particular, a row `[count, 0, 1-count]` may satisfy probability
range and mass checks even when its first entry is a reset-event count. Those
numerical checks alone do not establish the source role.

Regression coverage includes a real synthetic sender publication and full
six-tick candidate evaluation, followed by a test-only fault that substitutes
the reset count into the first-hit slot. The test requires rejection, exact
parent-byte restoration and a fresh matching restored evaluation. This fault
is explicitly outside the sender weight edit language: it tests the runtime's
producer-role defense and compensation, not a claim that sender weights can
rewire the fixed Rust evaluator.

F32 reductions use explicit sequential multiply/add; the implementation does not
request fast-math or fused multiply/add. Cross-language qualification therefore
checks fixed absolute tolerances and decisions, rather than asserting bitwise
agreement with a BLAS implementation. Within one native binary, a restored
original artifact must reproduce the canonical output bytes.

The binary input layout is little endian: `HCSNIN1\0`, four u32 dimensions
`queries,6,2,9`, nine F32 means, nine F32 standard deviations, one F32 baseline
scale, raw `[query,tick,choice,feature]` F32 values, raw final `[query,choice]`
baseline F32 values, and one i64 binary label per query. The limit is 80 queries.
Rust computes `(raw-mean)/sd` and `raw_baseline/scale` in F32.

Output is `HCSNOUT1`, u32 query count and feature width20, then F32 arrays
`[query,choice,20]` features, `[query,choice,2]` raw heads and `[query,choice]`
scores. Six F64 physical maxima follow in the receipt's stated order, followed by
F64 mean squared margin error and u32 correct count. Margin arithmetic is F32
head1-minus-head0, F32 baseline-plus-contrast, then F32 choice1-minus-choice0;
only the final squared target error and average use F64. This objective is a
finite diagnostic, not the NDU global objective.

The CLI captures admitted artifact bytes before computation and reopens all
named inputs afterward to verify unchanged identities. The result uses a new
output file and never activates, overwrites or publishes a model. Artifact
patch/rollback ownership remains with the Runtime transaction layer.

This explicit-path example is a standalone research CLI. Its path checks are not
MCP workspace admission, and it must not be exposed as an MCP operation without
the Runtime's workspace and artifact-owner policy layer. A shared 60-second
wall deadline covers file reads and the complete computation, with checks at
every query and tick. Admission or numerical failure produces no result file.
