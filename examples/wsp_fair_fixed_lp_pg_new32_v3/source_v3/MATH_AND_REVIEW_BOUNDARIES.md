# Fixed endpoint mathematical and evidence review

## Value and risk are different declared objects

Let p_ij be the exact normalization of the original stored edge probability
words. In the fixed topological finite graph, p_ij >= 0 and each legal
continuation row sums to one. With original stored terminal rewards and fees,
the reverse recurrence in finite_value.values uniquely defines V^pi.

For the candidate policy, normalized root occupancy d satisfies the finite
performance-difference identity
V^candidate(root)-V^A(root) =
sum_i d^candidate_i [ r_i-V^A_i ]
for terminal decisions and the analogous
sum_j p_ij(V^A_j-fee_ij)-V^A_i
for continuation decisions. The existing helper verifies the exact identity.
This does not rerun the retained A DP and does not provide independent authority
for A: its full stored vector and provenance are hash-bound to the original run.

The risk helper defines a secondary terminal-charge random payoff using the
stored posterior and Bernoulli +/-1, or STOP 0, minus stored terminal charges.
It independently verifies Efee = E(C_terminal)-C_i+E(eta) and
E(payoff)=V_i+E(eta)+E(terminal reward correction)-C_i. Exact Fraction arithmetic
makes these identities meaningful even where raw floating fee subtraction and
terminal posterior multiplication differ by one stored word. Risk expectations
must not silently be relabelled as the primary stored-reward/fee value.

## What can be proved without another fit

If two legal action vectors coincide, reverse induction proves equal V at
every state for each fixed law. A larger last-layer min-margin can therefore
have zero NDU gain when actions are unchanged. The already completed old1004
comparison observed that case; this new protocol does not adjust endpoints.

Same 49 Belief weights plus actual returned belief/terminal-score byte equality
proves equality of per-state expected Bernoulli Brier on each unchanged stored
posterior. Any identical, fixed weighting (all-state, root or retained A
occupancy) preserves that equality. Candidate-dependent occupancy need not.

Min_l mean_world V_l is a fixed-law-after-policy-evaluation diagnostic. It is
not the rectangular Bellman operator min_l applied anew at each node, nor an
optimization over weights. The LP and PG policies do not receive a law id.

## Evidence and selection limits

Whole artifact SHA + canonical SHA + exact outside-Q equality binds each
carrier. The original LP numerical result still has failed-worker provenance;
the post-failure continuation owns its certified endpoint and first carrier.
This evaluator neither reruns that continuation nor upgrades its status.

All32 original worlds and two endpoints are fixed. The protocol is post-exposure
to the old four-arm new32 outcomes, even though the endpoints were already
fixed. No seed, subset, scalar, tie-breaking change or alternative endpoint
may be selected here. Completeness is independent of whether the measured
quality is positive or negative; no automatic adoption is emitted.

Current complete candidate forwards are fresh; the original A forward and
fixed graph/value/risk artifacts are retained. Numerical profile keys and
recorded dynamic-library identities are checked. H was not returned in the
original evidence and is not independently recomputed here. This is not an
unconditional cross-platform equality theorem or a general utility theorem.

## Necessary static review

Review ownership in OriginalInputs/global_evidence, complete canonical carrier
selection, the raw fixed-law graph conversion, all first-index ties, the exact
three-helper SHA pins and the 30132/128/128/128 counters. Missing or malformed
roles must fail closed. Readout is full Actor.predict; no hidden-feature matrix
substitute is permitted. Qualification is not executed by source preparation.
