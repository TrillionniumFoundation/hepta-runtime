# WSP35 certificate argument

## Fixed observations and labels

Each x has 49 coordinates: the 48 stored hidden values and an explicit +1 bias. Binary64 values are interpreted exactly by Fraction(float_value). WSP35 reads them from the separately bound WSP30 snapshot; it does not regenerate H.

For each law and each state, read legal terminal rewards from the stored point graph and check them against the matching binary64 terminal array. Their exact lower/upper bounds must coincide and terminal edges must be empty. With both submits legal, d=r5-r4 gives label +1 if positive and -1 if negative. Zero gaps have no directional target. All states, masks, optimal terminal sets, pending/history timing and target_tick remain in the dataset.

These are exact rational values of stored binary64 expectations, not an exact unrounded CTMC law. The direction labels do not demand immediate submission: abstention and continuation actions can still be optimal. See the original WSP29 `terminal_label` source, copied into [semantics.py](semantics.py), and the source-bound [loader](load_snapshot.py).

WSP33's completed result SHA `94b25487e777a90d688731c629fba0adc48e7c2dc6553c2572e1d6fd40cc23f0` records 1004 strict rows for each law and no ties/exclusions. WSP35 verifies these counts and the original per-world label-pair table rather than inventing a new label-array hash. The loader's eventual label-record hashes will be new observations, not historical hashes.

## Original B: a witness or a mismatch, not an infeasibility test

Original B is row 3 of `network.w2` followed by `network.b2[3]`, matching the historical head function. For every strict row compute m_i=y_i(x_i dot B) with exact rational arithmetic.

If all m_i>0, the existing binary64 B words are a constructive strict affine separator for that law and fixed dataset. If any margin is zero or negative, it establishes a mismatch of original B. It says nothing by itself about whether a different affine B could work. The learned-law arm therefore makes no nonseparability claim.

Report positive/zero/negative counts and exact minima per world and pooled. The independent-law original-B report is computed before search and independently reproduced by the certificate coordinator. Full weight and margin vectors remain private; public outputs carry exact scalar bounds and hashes.

A tiny exact positive affine margin is not a machine sigmoid or full-predict guarantee. Floating reduction, nonlinear rounding and action ties are outside this run. Likewise, a correct direction is not a calibrated posterior.

## Normalized capacity program

For independent-law strict rows define G_i=y_i x_i. Solve once:

    maximize t
    subject to G beta >= t 1,
               -1 <= beta_j <= 1,
               -1 <= t <= 1.

There are 1004 rows and 50 variables including t. One beta is shared across both worlds. Law identity is not appended to x.

The box is a normalization, not an edit budget. The zero vector with t=0 is feasible, so 0<=T*<=1. If an unrestricted beta has finite minimum margin m>0, set s=max(1,||beta||_infinity) and divide the whole beta, including its bias, by s. Then min(1,m/s)>0 is feasible. Conversely any feasible t>0 is a strict separator. Hence T*>0 exactly when some affine separator exists.

An optimizer reporting infeasibility or a negative optimum cannot override the explicit zero feasible point. Such numerical messages are retained as diagnostics.

## Exact positive verification

Interpret every returned finite binary64 weight as its exact rational value. Compute all signed margins without a tolerance. For a strictly positive minimum m, certify

    L = min(1, m / max(1, ||beta||_infinity)) > 0.

Original B is also an admissible positive witness. A nonoptimal numeric status does not invalidate an independently checked exact positive witness. Conversely a nominally successful solver result with a nonpositive exact margin is not accepted.

If no positive witness exists, the lower bound is the universal zero bound, not the failed candidate's negative minimum. A positive L proves capacity, not closeness to original B, optimal edit size, optimal margin, or installability. Exact normalized optimality is claimed only if exact lower and upper bounds coincide.

## Exact negative verification

A strict separator is impossible when a rational vector lambda satisfies

    lambda >= 0,
    sum(lambda) = 1,
    G^T lambda = 0 in every coordinate.

For any hypothetical strict separator, the nonnegative weighted sum of strictly positive signed margins would be positive, contradicting the zero stationarity vector. Conversely, if zero is outside the convex hull of the finite G rows, strict separation of that compact convex set from zero supplies a strict separator. Thus this convex-hull witness characterizes nonseparability on the fixed feature/label set.

For any normalized nonnegative lambda, including a nonstationary one,

    t <= beta dot (G^T lambda) <= ||G^T lambda||_1.

Therefore U=min(1,||G^T lambda||_1) is a valid upper bound. A small positive U does not prove impossibility. Every coordinate must be exactly zero. Approximate residuals and solver status are insufficient.

The retained code clips the negated binary64 inequality marginals at zero and exactly normalizes them. This yields a candidate lambda whose stationarity must still be verified. Identical Fraction feature vectors with opposite labels give a two-row witness with weights one half each; +0 and -0 represent the same mathematical feature value.

## One reconstruction and unresolved outcomes

When no positive or exact negative witness exists and a normalized numerical dual is available, allow one exact RREF reconstruction on exactly its positive support. Retain original row/support order, first nonzero pivot choice and original exact free-variable values. The maximum system has 50 equations and at most 1004 support entries; each Fraction is capped at 65536 bits.

The reused 30-second guard is checked at row/reduction boundaries. It is not a preemptive bound on one rational operation. The whole process also has an outer 180-second limit and an externally configured memory budget. Inconsistent support, negative reconstructed weights, missing dual, nonzero stationarity or resource exhaustion leave the relevant inference unresolved. No alternate support, threshold, free-coordinate search or LP retry is allowed.

A positive and an exact negative witness cannot coexist, and exact L>U is impossible. Either contradiction fails the run and preserves evidence.

## Numerical-call timing versus proof

HiGHS time_limit=30 is supplemented by a separate supervisor. A ready worker has already assembled the fixed float matrix and bound its source/backend/input identities. Before sending GO, the supervisor starts a 30-second monotonic window. Both a complete RESULT message and worker exit must occur by the deadline; late files never supply beta or dual values to verification.

On timeout, the supervisor kills/reaps that worker once and preserves all output. Confirmed solver returns and an upper bound on entered calls are distinct counters; an interrupted call is not fabricated as a successful solve. Already established original-B or exact alias evidence may still resolve capacity without a returned numerical result. Exact postprocessing has its own budget outside the LP window.

The supervisor records release-relative result receipt and process exit times separately from final collection time. Scheduling, kill or collection overrun is disclosed rather than renamed a mathematical 30-second bound.

## Relationship to WSP33 and NDU

WSP33 proved opposite terminal-direction requirements for the same law-blind input under the two oracles. Such a joint strict-sign requirement is incompatible for any shared affine B. WSP35 does not repeat that joint problem.

This joint conflict does not establish a defective belief module or an infeasible retained-value NDU policy problem. Different oracle assumptions can legitimately prefer different directions, and READ/WAIT remain available in many states. A positive single-law capacity result does not imply the two laws can share a strict separator.

If independent-law capacity is certified, a later installation proposal still needs an edit budget, machine-level checks, full-policy value constraints and genuinely new evaluation data. If capacity is exactly excluded, the conclusion concerns these fixed features and labels: it motivates examining information, target assumptions, feature design or head class, without identifying a unique weight defect. No B is installed here.
