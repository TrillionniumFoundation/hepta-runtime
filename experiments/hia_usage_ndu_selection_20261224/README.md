# Measured HIA source-strategy selection with original NDU evaluator

This private finite experiment connects actual contextual source-level
optimization to agent-level advisory choice. It is not automatic adoption
or proof of global performance/safety.

Inputs are exact #602 baseline and #604 optimized usage projection
qualification receipts, original u64 arithmetic proof and paired host
benchmark. Every evidence digest is included. Cost is measured median
process CPU normalized to the baseline for each workload; uncertainty is
observed maximum absolute dispersion normalized to the same baseline
(not a probability). Resource is incremental native image extent over
the current same-backend baseline; abstention means retaining that
baseline. Equal-weight aggregate is explicit per backend. The deliberately
unverified shortcut has hypothetical zero cost only as a hard-constraint
negative control, never as a measured plan.

Run actual pinned original NDU ranking binary (Rust source attestation,
upstream d3c2d760eca5065fc966820379c35c6e8d56e855) via the existing
identity-checking native_rank path for four independent workloads and
one equal-weight aggregate on each Direct and historical B2 backend.
Ten actual distinct requests receive ten UniqueParetoRecommendation
results recommending the optimized shift/add candidate, and reject the
unverified shortcut for HardConstraintViolation. Every complete actual
result and frozen objective, metrics, and source evidence identity is
retained. Authority is ADVISORY_ONLY and neither proves_program_safety
nor global_optimality_established is true. The native HIA recursive
evaluation project is separate; this uses the actual original ranking
Rust bridge to select a measured source strategy, not a claim that the
entire ranking service is already HIA-native.

No actual user work is dispatched and no policy/default/install is changed.
