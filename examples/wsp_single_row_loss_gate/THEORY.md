# Exact pointwise CE gates for a single softmax output row

Status: symbolic derivation only. No new model, solver, training, checkpoint, logits, or native execution. This is a consequence of standard softmax monotonicity; no novelty claim.

## Contract

K>=2, all logits are finite real numbers, labels are fixed one-hot classes, and the representation h_i is frozen. Only output row c changes:
z_i'=z_i+d_i e_c, d_i=h_i^T delta_w+delta_b.
Omit delta_b when the bias is frozen. No other output row, normalization, temperature, encoder, transition law or target changes. CE is negative log probability; Brier is the sum of squared errors over classes.

A generic Call/Put value pair or Continuation Q vector is not automatically a softmax classifier. Actual dtype, row support and forward semantics must establish this contract.

## Exact CE equivalence

Let p_c=softmax(z)_c. Since 0<p_c<1,

CE_y(z+d e_c)-CE_y(z)
=log(1+p_c(exp(d)-1))-1[y=c]d.

Its derivative with respect to d is softmax(z+d e_c)_c-1[y=c], strictly positive for y!=c and strictly negative for y=c. Therefore, with no small-step approximation:

* y!=c: CE does not increase if and only if d<=0.
* y=c: CE does not increase if and only if d>=0.
* CE is unchanged if and only if d=0.

This theorem does not require an initially correct prediction. Write s_i=1 for y_i!=c and -1 for y_i=c. The entire pointwise protected-CE domain within this edit family is exactly the linear system s_i d_i<=0, intersected with the parameter box. Expressing it needs no softmax approximation, analytic gradient or backpropagation. Finding a feasible repair may still require a solver.

## Correct labels and Brier

If the original ideal-real first-index argmax is y_i, its CE sign condition also preserves that class: raising the true row or lowering one wrong row cannot create a winning competitor. Weak inequalities preserve the existing first-index tie outcome. A machine-correct label alone is not proof of this ideal-real source premise.

Let S2=sum_j p_j^2. For y!=c,
partial B_y/partial z_c = 2p_c(p_c+p_y-S2).
In the correct-class cone p_y>=p_j for all j, S2<=p_y. The derivative is strictly positive. Lowering the wrong row preserves that cone along the whole path, so d<=0 makes Brier nonincreasing.

For y=c,
partial B_c/partial z_c = 2p_c(2p_c-1-S2)
<=-2p_c(1-p_c)^2<0,
using S2>=p_c^2. Raising the true row decreases Brier even without a correct-source premise.

Thus, for protected rows with certified ideal-real correct source labels, the single-row CE sign conditions preserve their labels and pointwise Brier. Separate Brier cuts are redundant for this restricted family. This does not extend to simultaneous changes in several logits: the full-head counterexample improving CE while worsening Brier remains valid. Originally incorrect protected rows with y!=c still need a separate Brier check.

## Damping obstruction

For a fixed ideal-real direction and alpha>0, d_i(alpha)=alpha*d_i(1), so signs are unchanged. If any protected row has the harmful CE sign, no positive damping on that ray can satisfy all protected pointwise CE constraints; alpha=0 is the only safe point for that row.

A smaller positive step can satisfy a class-average recall allowance while still violating pointwise CE. This is a distinction between gates, not a numerical claim about a particular retained example. Encoded floating-point candidates can depart from the ideal scaling ray by rounding or underflow and need a separate artifact check.

## Cheap verifiable gate

Compute rigorous dot-product intervals [l_i,u_i] for each frozen-feature displacement:

* y_i!=c requires u_i<=0.
* y_i=c requires l_i>=0.

An interval straddling zero is UNRESOLVED. A separately proven exact zero may pass as equality. No tolerance can silently turn a strictly positive harmful sign into PASS. Claiming Brier preservation via the theorem additionally requires the certified correct-source premise.

Existing native affine arithmetic may be reused only after matching its actual dtype, layout, rounding, overflow, alias and feature-identity contract. This note does not claim the new gate is already implemented in HIA. An encoder/feature/target/retention/artifact binding is necessary before the certificate can authorize a weight edit.

## Target repair and NDU remain separate

For a target with true class y=c, first-index repair requires z_c+d>z_j for j<c and z_c+d>=z_j for j>c, or an explicitly declared positive margin against all competitors. Combined with the protected CE signs and parameter box, this is finite linear feasibility; strict inequalities must be handled explicitly. An exact infeasibility certificate can avoid repeated training within this family.

When c is not the target's true class, lowering c cannot rearrange unchanged competitors. Linear feasibility does not prove a serialized machine edit passes, generalizes, or improves control utility.

If every relevant action remains unchanged under fixed rewards and transitions, the rollout law and NDU value remain unchanged even when calibration improves. The value comparison therefore remains mandatory.

## Relation to the completed nine-checkpoint replay

The replay selected on validation balanced-accuracy improvement with at most 0.02 per-class recall loss, not on these pointwise CE conditions. The selected artifacts and original test logits are retained. A separately declared post-hoc diagnostic can read them for every frozen arm/case and count pointwise CE/Brier changes without new forwards, parameter selection or training. It is not a fresh holdout.

For this note: checkpoint/tensor decodes=0, model forwards=0, LP=0, BP=0, native calls=0. No general BP-replacement, global optimum, or live-trading gain is claimed.
