# Independent symbolic review: exact single-row CE retention gate

Reviewer: /root/native_snapshot.
Reviewed theory: runtime Git blob 76d002ac47b44c1c8c55eb7ede4204c3119320f5,
5750 bytes, SHA256 be8918352992206cb3eedd1cfb25dd1c9e4bc83e661e2893f6420f7c2491bdb3.

Result: PASS_SYMBOLIC_STATED_SCOPE. No blocking mathematical finding.
This review constructs no new example and runs no data, model, checkpoint,
solver, gradient, native kernel or numerical test. It makes no novelty claim.

## 1. Exact CE sign equivalence

The assumptions K>=2 and finite real logits are essential to the strict
claim: they imply 0<p_c<1. With only coordinate c shifted by d, the softmax
normalizer changes by the positive factor 1+p_c(exp(d)-1). Therefore

  Delta CE_y(d) = log(1+p_c(exp(d)-1)) - 1[y=c]d.

Its derivative is p_c(d)-1[y=c]. It is strictly positive when y!=c and
strictly negative when y=c, for every finite d. Since Delta CE_y(0)=0,
the stated equivalences follow globally, without a small-step argument:

  y!=c: Delta CE<=0 iff d<=0;
  y=c:  Delta CE<=0 iff d>=0;
  Delta CE=0 iff d=0.

This is valid even for an initially incorrect source prediction.
For d_i=h_i^T delta_w+delta_b, the exact pointwise protected-CE domain in
this edit family is the intersection of s_i d_i<=0 with the declared
parameter box, where s_i=1 for y_i!=c and -1 otherwise. Bias-frozen cases
must set delta_b=0; they cannot silently acquire a bias coordinate.

The result is an exact characterization for this one-row, fixed-feature
softmax family. It is not a characterization for hidden edits, simultaneous
multiple-row changes, a changed temperature/normalization, soft labels,
tolerance-relaxed CE caps, or a generic value vector.

## 2. First-index label retention

If the original ideal-real first-index winner is y, then either raising
the true row or lowering a wrong row preserves every comparison needed for
that same winner. Earlier-index competitors already had strict margins;
later-index competitors may have weak ties. The allowed edit cannot
reverse either kind of comparison. The d=0 equality case also preserves
the original tie result.

A closed correct-class cone is enough for the Brier derivative statement,
but it is not alone enough to certify a particular first-index winner.
The source note correctly separates ideal-real correct labels from a
machine-reported label. Actual F32/F64 argmax must not be substituted for
the exact source premise without a margin/rounding certificate.

## 3. Brier monotonicity and the correct-source condition

For the sum-over-classes Brier loss,
B_y=sum_j p_j^2-2p_y+1. Write S2=sum_j p_j^2.

When y!=c,

  partial B_y / partial z_c = 2p_c(p_c+p_y-S2).

Within the true-class-maximal cone, p_j<=p_y gives
S2=sum_j p_j^2<=p_y sum_j p_j=p_y. Thus the derivative is strictly positive.
Lowering the wrong row preserves this cone throughout the entire segment:
the ratios among unchanged rows stay fixed, while c only becomes smaller.
Consequently d<=0 guarantees Brier nonincrease for every finite edit
satisfying the stated source-cone condition.

When y=c,

  partial B_c / partial z_c = 2p_c(2p_c-1-S2)
                           <= -2p_c(1-p_c)^2 < 0,

because S2>=p_c^2 and 0<p_c<1. Raising the true row therefore reduces Brier
even when the original source is incorrect. The note already states this
stronger true-row case correctly.

The unified protected-correct-source recipe is valid and conservative.
A minor implementation clarification is useful: the extra correct-source
premise is required for the wrong-row Brier implication, but not for the
true-row Brier implication. Requiring it uniformly is safe; presenting it
as logically necessary for y=c would be unnecessarily restrictive.

For the stated one-row family and certified correct protected sources,
separate pointwise Brier cuts are redundant once the CE signs pass.
This does not conflict with the previously retained multiple-row CE/Brier
counterexample. No new counterexample was constructed in this review.

## 4. Positive damping obstruction

For a fixed ideal-real direction, d_i(alpha)=alpha*d_i(1). Every positive
finite alpha preserves its sign. Strict monotonicity above therefore makes
a harmful protected CE sign harmful for every alpha>0. On the nonnegative
ray, alpha=0 is the only safe point for that row.

This is an obstruction for the pointwise CE gate, not for a class-average
recall allowance or an average CE objective. It does not rule out a
different direction, a negative ray, another editable support, or a
different protection domain.

A serialized floating-point update may round to zero or otherwise leave
the exact ideal scaling ray. Such a candidate needs an actual stored-word
and forward check; this theorem alone neither accepts nor rejects its
machine behavior.

## 5. Interval admission and finite target feasibility

The interval gates are correctly one-sided:

  y!=c requires a certified upper bound u_i<=0;
  y=c requires a certified lower bound l_i>=0.

An interval containing both safe and harmful possibilities is unresolved,
including a boundary-touching interval that does not satisfy the relevant
one-sided test. Exact zero is admissible as equality. A positive numerical
tolerance cannot turn a proven harmful sign into a valid nonincrease
certificate.

For a target whose true class is the edited row c, the operational first-index
repair constraints are z_c+d>z_j for j<c and z_c+d>=z_j for j>c. Together
with protected CE signs and a parameter box this is finite linear
feasibility with explicit strict inequalities. The note does not confuse a
floating solver status with an exact infeasibility certificate.

For a target with true class different from c, lowering c leaves every
comparison among the other logits unchanged. The stated limitation follows
directly; no data-driven diagnosis is implied.

## 6. Limits relevant to Hepta and the completed paper replay

The replay's maximum two-percentage-point per-class recall loss is not a
pointwise CE or Brier gate. A method passing that validation rule may lose
some originally correct examples and may worsen individual losses. The
available retained artifacts could support a separately frozen diagnostic,
but this review performs no such diagnostic.

Hepta Call/Put and Continuation Q are not automatically a softmax classifier.
Their actual row support, dtype, normalization, feature identity and forward
map must first establish the theorem's premises.

Even proven pointwise calibration improvement does not imply a changed
decision policy or increased NDU. Under fixed rewards and transitions,
unchanged actions on all relevant reachable states imply unchanged
trajectory law and value. If actions do change, their downstream value and
fees remain a separate acceptance obligation.

## Conclusion

The exact CE iff, correct-cone wrong-row Brier monotonicity, unconditional
true-row Brier monotonicity, first-index preservation and positive-damping
obstruction are all correct under the declared contract. The source keeps
ideal versus machine behavior, class-average versus pointwise protection,
and calibration versus NDU value distinct. No mathematical correction is
required before publishing this theory. The optional clarification in
Section 3 only distinguishes a sufficient unified implementation rule from
the weaker premise needed in the true-row subcase.
