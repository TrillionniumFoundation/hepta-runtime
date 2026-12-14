# Root mathematical scope review

The root read all five V2 documents before publication and independently checked the CE supporting-plane/strict-direction claims, weak-duality signs, interval cut slack, sufficient curvature bounds, and the restricted Brier proof. This review performs no dataset scan, tensor construction, derivative-array evaluation or solve. It makes no claim that the theorem is first in the literature.

## Restricted Brier result

For one-hot true class y and fixed threshold beta, the x-space set defined by
||(sum x,x)||_2 <= sqrt(beta)(1+sum x), 0<=x<=1
is convex and downward closed because sum x_j^2<=sum x_j. Coordinatewise convexity of exp then proves quasiconvex sublevels on the correct-label logit cone. The auxiliary x formulation is exact in both directions.

The premise is fixed features and affine logits along the weight segment, with both endpoints in the same exact-real correct-label cone. A saved machine argmax is insufficient to establish the parent's ideal-real cone membership. beta is fixed, not an optimization variable. This is not a theorem about soft labels, hidden-layer curved paths, mean Brier alone, or candidate-occupancy-weighted Brier.

## Necessary does not mean sufficient

For three classes, true class y and nontrue logit ratios x=(1/2,1/2), parent Brier is 3/8. The candidate x=(3/4,1/3) remains strictly in the correct-label cone but has Brier 266/625>3/8. Its logit displacement is (log(3/2),-log(3/2)), whose dot product with the symmetric parent gradient is zero. Therefore the valid Brier tangent necessity cannot be used as a sufficient candidate gate.

For parent probabilities (51/100,35/100,14/100), true class first, the logit direction (0,1,-3) has CE derivative -7/100 and Brier derivative 28077/250000>0. A sufficiently small positive step remains in the correct-label cone while improving CE and worsening Brier. A joint CE+Brier exclusion therefore does not establish CE-only exclusion.

## Dual and physical boundaries

One proposed joint LP may yield two rational certificates. Dropping its Brier multipliers and recomputing q, the absolute residual term and the RHS gives a separately valid CE-only bound, with no second solve. A solver proposal need not be primal feasible to produce a valid weak-duality bound, but nonnegative normalized multipliers and all original exact coefficients must be verified. Infeasible/unresolved solver output is not an infeasibility certificate.

The proof concerns exact-real affine logits. No uniform F64/BLAS/libm envelope has been established over the whole parameter box. Neither the ideal dual nor the current ordinary HiGHS QP closes that physical or conic-solver gap. The initial protocol is a proposal, not dispatched science. Source implementation, transport admission and a separate bounded execution remain pending.
