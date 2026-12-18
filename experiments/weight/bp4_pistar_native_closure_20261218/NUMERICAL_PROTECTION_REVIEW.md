# BP4-centered Q147 repair: independent numerical review

This is the new inner problem proposed on 2026-12-18: minimize the squared
Q147 distance from stored F32 BP4, keep B49 and the body fixed, change
`iid_45/local23` from READ to WAIT, and preserve the desired policy on each
law's positive-support closure. It is a different problem from the earlier
R-centered conditional certificate. An infeasible sufficient inner problem
does not prove the original network-edit problem infeasible.

## Tie-aware action preservation

The pinned original evaluator uses the first legal maximum, with action order
STOP=0, WAIT=1, READ=2, REPAIR=3, SUBMIT_0=4, SUBMIT_1=5. To preserve winner
`w`, the actual score must be strictly larger than every legal score `u<w`,
and at least as large as every legal score `u>w`.

Consequently, fixed STOP/terminal comparisons must be checked directly with
the frozen actual FP64 score words. A legal zero tie, such as STOP=SUBMIT_0=
SUBMIT_1=0 with STOP selected, must not receive a fabricated positive margin.
For editable comparisons, the proposed strict reserve is `2^-40` only for
an earlier-index competitor; weak comparisons have zero semantic reserve.
The target has the separately declared `2^-15` separation, and the numerical
solver reserve is `2^-42`. Numerical reserves apply only to editable rows.

## Difference bound anchored at actual saved scores

Let `h` be the exact rational lift of the cached binary64 hidden49 vector,
`b_a` the exact stored BP4 F32 row, and `q_a` an absolute continuous Q row.
Write `q32_a = RN32(q_a)`. The program is anchored at saved original Actor
scores, not at a fresh approximate recomputation of the baseline.

For an editable action, under the stated binary64 arithmetic model,

```
new_actual_score - saved_actual_score
  = h·(q_a - b_a) + h·(q32_a - q_a) + e_new - e_old.
```

Both old and new dot-product errors are needed. For a winner/loser
comparison, sum the following allowance for each editable action in that
comparison; fixed terminal terms cancel exactly when their actual words
remain unchanged:

```
E_action = E32_action + E64_old_action + E64_new_action.
```

With the declared box `d=2^-10`, a conservative predeclared constant is

```
u32 = 2^-24
u64 = 2^-53
gamma100 = 100*u64 / (1 - 100*u64)
M_j = |b_aj| + d
epsilon32_j = u32*M_j + 2^-150
E32_action = sum_j |h_j|*epsilon32_j
E64_old_action = gamma100*sum_j |h_j*b_aj| + tiny
E64_new_action = gamma100*sum_j |h_j|*(M_j+epsilon32_j) + tiny
tiny = 100*2^-1074 / (1 - 100*u64)
```

These constants are computed from frozen inputs and a fixed domain, not tuned
after an outcome. The 49th coordinate represents the bias. The conservative
100-operation allowance covers the 48-product head dot plus bias for ordinary
binary64 multiply/add evaluation; FMA reduces the number of rounding steps.
The model requires round-to-nearest, no overflow, and gradual underflow if
the stated `tiny` term is used. The existing numeric profile establishes RNE
and pins the numeric implementation, but does not by itself constitute a
formal proof of every BLAS instruction or FTZ/DAZ state. Final original-Actor
action verification is therefore retained, independently of this inner
mathematical certificate.

A sufficient lower bound on the new comparison is the exact saved score gap
plus `h·(q_w-b_w) - h·(q_u-b_u)` for editable actions, minus the action error
allowances. Apply the strict/weak predicate to that lower bound. Solver
success is insufficient; recheck the frozen endpoint with exact rational
arithmetic and retain rejection without a second optimization attempt.

## Absolute parameters and the stored box

Use absolute Q147 variables. If the solver instead outputs delta words and
the implementation forms `b+delta` in FP64, the formation addition introduces
another rounding error not automatically covered by the F32 cast bound.
Absolute variables avoid this extra unmodelled operation; exact differences
are reconstructed afterward as `Fraction(Q_word)-Fraction(BP4_word)`.

Continuous bounds `b-d <= q <= b+d` do not automatically imply the stored
F32 point remains in the same box. Across a binade boundary an endpoint can
round outward. Two acceptable predeclared treatments are:

1. Use inward F32 endpoints: `L` is the smallest F32 value at least `b-d`,
   and `U` the largest F32 value at most `b+d`. Constrain continuous Q to
   `[L,U]`; monotonic nearest rounding then keeps the stored point in the box.
2. Keep the continuous box and independently check every stored F32 word
   against the exact original box; reject an outward result.

No post-result widening of the box or margin is part of either treatment.

## Closed-form projection scope

For one target halfspace `a·delta >= t`, with `t>0`, the exact minimum-distance
projection is `delta*=t*a/||a||^2`, with objective `t^2/(2||a||^2)`. If that
exact point also satisfies every frozen constraint and box endpoint, it is
the unique optimum of the continuous inner problem. If it does not, it can
be the declared warm start for at most one numerical solve.

FP64/F32 conversion generally changes this point. A stored candidate can
receive a feasible objective upper bound and a gap above the single-row
lower bound; the continuous argument does not establish a globally optimal
F32 lattice solution. Record the analytical projection separately from the
numerical solver count.

## Closure and admission

First freeze the complete desired policy: all 71,433 BP4 action bytes with
only the single READ-to-WAIT override. For every world, compute closure under
each fixed law separately, following strictly positive original masses.
Only then take the union. Combining law edges before traversal can admit
paths that mix laws and is not the same construction.

If the actual edited Actor chooses the desired action at every state in that
union, induction over the finite DAG establishes identical reachable policy
behavior for each fixed law. This condition concerns the edited Actor, so
the integer HIA closure check alone cannot establish it. Retain the original
Actor action gate and the declared root-value/NDU quality gates.

Three predicates must remain distinct: a tool's structural/finite diagnostic
success, satisfaction of parameter/identity/budget constraints, and quality
admission. A diagnostic `ok` can coexist with a failed reported budget flag.
The HIA support result likewise certifies support of the supplied graph and
policy; it is not a parameter edit, optimizer certificate or model adoption.
