# Native qualification under an exactly row-normalized stored law

This adds the separate profile
hepta.joint-renewal.normalized-policy-delta-guard.v1 to the existing
weight_policy_semantic_roundtrip owner. The original raw profile retains its
original branch arithmetic and evaluated law. The same opaque fixed-network
capability, immutable artifact publisher, exact displacement gate and mandatory
full-byte inverse apply to both profiles.

## Internally generated proof inputs

The caller supplies the two source-bound full checkpoints and public schedules.
The original lossless F64 overlay is authenticated before any artifact is
published. Only the 4324 network words may differ. There is no graph, score,
posterior, branch role, history count, numerical error certificate or PASS input.

The native engine enumerates complete causal States, including exact charge
words and ordered successful observations. It runs both actual networks on the
same physical inputs. The policies remain functions of the existing raw-table
encoder; this profile changes the law used to evaluate those fixed policies.
It does not silently replace the model's features with normalized beliefs.

For each internally admitted stored T row, the evaluated law divides every
entry by that row's exact real sum. Decoder rows C are normalized separately.
The stored reliability r and failure f are exact real numbers; 1-r and 1-f are
their exact complements. Fees remain the original represented
RN(successor.charges-state.charges) words inside each weighted branch.
This is a finite declared model law, without market or epistemic calibration.

## Ratio and arithmetic obligations

Outward row sums supply extrema [a,b] for T and [cmin,cmax] for C.
The existing positive-operation posterior theorem requires T row sums within
1 plus or minus 2^-30, C entries at least 1/128 and at most one, six transitions,
and at most three successful observations. The normalized profile also enforces
the same row-sum range on C, and rejects unsupported floating arithmetic.

Let m count the successful observations in the actual State and ell be the tick
of its last successful observation, or zero when the history is empty. The
runtime derives these values and verifies their causal ordering, source tick
and current-at-due reliability. It does not use the current decision tick as
the denominator's normalization tick.

The raw endpoint mass at H=6 is multiplied by an enclosing factor
[a^ell cmin^m / (b^6 cmax^m),
 b^ell cmax^m / (a^6 cmin^m)].

For a successful observation at k=current_tick+1, the raw success weight is
multiplied by
[a^ell cmin^m / (b^k cmax^(m+1)),
 b^ell cmax^m / (a^k cmin^(m+1))].

The raw endpoint receives the fixed proved error band 2^-41; a raw success
weight receives 2^-39. Both are widened before the ratio multiplication.
Only the nonnegative half-line is imposed on the raw band. The normalized
result is then intersected with [0,1] or [0,1-f]. Failure weight f and a
no-completion deterministic weight one remain exact. The two success bands
are additionally tightened using their exact sum 1-f.

The source and proof basis is TrillionniumFoundation/hepta-private-ci,
commit e6c9a23eff3969767b981142bb579640a8bf1dc1,
qualification/wsp_normalized_policy_20261201/PROOF.md,
branch_roundoff.py, normalized_delta.rs and band.rs. The branch theorem
evaluated all 56 bounded prefix/history patterns with exact rational arithmetic;
its declared bound is independent of observed model errors. The native bridge
reuses those proved bounds only within their explicit admitted range.

The positive-support lemma is part of that range: exact predictive likelihood
exceeds 1/256, the computed likelihood exceeds 1/512, and RN(1-f) is at least
2^-53 whenever f<1. Both successful native branches are therefore positive
normal numbers. At f=1 both success weights vanish; at f=0 the failure edge
vanishes. The new law has the same support. No uncertainty set adds mass to
omitted zero edges.

## Full-policy certificate and failure behavior

The common-policy fee cancellation, shared posterior terminal difference and
A_KEEP+P_candidate*Delta recursion are unchanged. Edge interval multiplication
contains the actual normalized law even when bands are correlated. Intersecting
with independent V_candidate-V_KEEP remains conservative. Identical actions
with exact zero child differences stay exactly zero. Unresolved negative lower
bounds are refused; none are clamped to nonnegative acceptance.

Every full State must have nonnegative lower gross gain. The uniform mean root
lower gain must exceed the explicit cost and threshold. Caller-declared cost
is not an independently measured utility cost. Finite disclosed schedules do
not establish population noninferiority. The source implementation digest now
includes the new law bridge; old source-bound results retain their old identity.

The proposed regression fixtures cover differently scaled T/C rows, f=0,
f=1/8 and f=1, an analytically known value of (1-f)/2-1/8, negative one-step
advantage, a normalized mass whose raw precursor exceeds one, and actual MCP
acceptance/refusal/inverse. This design document is not a claim that those
new tests or actual-checkpoint fixtures have already executed.

The next actual-checkpoint mechanism fixtures remain the already disclosed
GD128_FULL/world112 and failed B49/world63 cases. Their public schedules and
model bytes must be sealed against the new compiled implementation before
execution. No new holdout or production activation is authorized by this file.
