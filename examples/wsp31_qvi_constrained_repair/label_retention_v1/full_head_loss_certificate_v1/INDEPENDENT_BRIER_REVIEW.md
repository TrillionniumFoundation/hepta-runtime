# Independent symbolic review: Brier sublevels in the true-class-maximal cone

Reviewer: /root/native_snapshot. Date: 2026-12-14.

This is a symbolic review of the supplied claim, not a claim of literature priority or novelty. No dataset, checkpoint, retained array, model, tensor, solver, backprop update, or numerical experiment was accessed or executed for this note. Metadata hashing and Git persistence only preserve this text.

## Claim and proof

Let K>=2, let y be a fixed one-hot true class, and let p=softmax(z) for finite real logits. Use the sum-over-classes Brier loss B_y(z)=sum_k(p_k-1_{k=y})^2. Let C_y be the closed cone z_y>=z_j for all j!=y. This means true-class maximality, including ties, rather than a particular software argmax convention.

Set u_j=z_j-z_y, x_j=exp(u_j), S=sum_j x_j and Q=sum_j x_j^2. Within C_y, 0<x_j<=1, and

\[
 B(x)=\frac{S^2+Q}{(1+S)^2}.
\]

For a fixed threshold beta>=0, B(x)<=beta is exactly the SOC constraint

\[
 \|(S,x)\|_2\le\sqrt{\beta}(1+S).
\]

The norm is applied to a linear map; the right-hand side is affine in x with a fixed coefficient. Intersecting this set with [0,1]^(K-1) gives a convex set. The denominator is positive, so the square-root reformulation adds no solutions.

Moreover,

\[
 \frac{\partial B}{\partial x_j}
 =\frac{2[S+x_j+Sx_j-Q]}{(1+S)^3}
 =\frac{2[S-Q+x_j(1+S)]}{(1+S)^3}\ge0
\]

because Q<=S on the box. Thus the sublevel set is downward closed relative to that box.

For two feasible logit vectors and t in [0,1], their interpolated exponential differences satisfy

\[
 \exp((1-t)u^{(0)}+tu^{(1)})
 \le (1-t)\exp(u^{(0)})+t\exp(u^{(1)})
\]

coordinatewise. The right side belongs to the convex x-space sublevel set; downward closure includes the left side. The logit segment also remains in C_y. Therefore each fixed-beta Brier sublevel set is convex in the true-class-maximal logit cone. Common logit shifts do not affect the assertion.

## Exact auxiliary-variable representation

For fixed beta>=0, membership in that logit sublevel set is equivalent to

\[
 \exists x:\quad \exp(z_j-z_y)\le x_j\le1,\qquad
 \|(\mathbf1^\top x,x)\|_2\le\sqrt{\beta}(1+\mathbf1^\top x).
\]

The exponential inequalities are convex epigraph constraints and the final condition is a fixed-coefficient SOC constraint. For the forward implication choose x_j=exp(z_j-z_y). For the reverse implication, the actual exponential vector is below feasible x in the box; downward closure gives its Brier bound. This is exact, not a relaxation.

Beta is fixed here. The display does not establish a jointly convex optimization formulation when beta is a variable multiplying the affine term through sqrt(beta).

## Necessary halfspace for an affine-logit edit

Suppose an example's logits are z_i(theta)=A_i theta+c_i. This includes a fixed-feature readout with a fixed editable support. Suppose both parent and candidate logits lie in the required cone and the candidate satisfies the individual cap

\[
 B_i(\theta_0+\delta)\le B_i(\theta_0).
\]

The entire parameter segment then lies in the parent's Brier sublevel set, hence its right derivative at zero is nonpositive:

\[
 b_i^\top\delta\le0,\qquad
 b_i=A_i^\top\nabla_z B_y(z_i(\theta_0)).
\]

The exact gradient is
\[
 \nabla_z B_y=2(\operatorname{diag}(p)-pp^\top)(p-e_y).
\]

This is necessary, not sufficient. It is an outer condition for the specified domain, not an acceptance proof and not an exclusion certificate for an unconstrained primary CE objective.

Required qualifications:

- Logits must be affine along the edited parameter path. Hidden-layer edits generally violate this.
- Parent and candidate cone membership must be proved under the intended exact semantics. A floating-point predicted label alone does not establish exact margins.
- The gradient or its relevant sign must be rigorously bounded if used in an exclusion certificate. Rounded near-zero dot products are not certificates.
- The derivative condition uses the parent's exact Brier as cap. A larger tolerance cap can allow a positive derivative from an interior parent.
- An average-only Brier cap does not imply individual caps. Candidate-dependent occupancy weighting is another objective and is not covered.
- The loss formula assumes a one-hot label. Multiclass soft targets require a separate derivation.
- Brier retention and true-class maximality cannot silently be added to a primary CE-only domain and then used to declare the original problem infeasible.

## Exact counterexamples

### Necessary does not imply sufficient

For three classes with true class first, take parent x=(1/2,1/2) and candidate x=(3/4,1/3). Both are strictly inside the cone. The logit-difference edit is (log(3/2),-log(3/2)). At the symmetric parent the two competing-coordinate gradients are equal, so b dot delta is exactly zero. But B changes from 3/8 to 266/625, which is strictly larger.

### Secondary Brier exclusion does not exclude primary CE improvement

Take exact parent probabilities (51/100,35/100,14/100), true class first, and logit direction d=(0,1,-3). Finite logits log(p_k) realize the parent, which is strictly in the cone. For CE=-log(p_y),

\[
 \nabla CE^\top d=-7/100<0.
\]

The competing Brier derivatives are 16023/50000 and 8673/125000, so

\[
 \nabla B^\top d
 =16023/50000-3(8673/125000)
 =28077/250000>0.
\]

Every sufficiently small positive step remains strictly in the cone, improves CE, and worsens Brier. This establishes the domain distinction without any experimental data or numerical simulation.

### The cone restriction cannot be removed

Use finite-logit endpoints with exponential differences x0=(4,1/10000) and x1=(100,100). Their Brier values are

\[
 3200080002/2500100001<3/2,\qquad 60000/40401<3/2.
\]

The logit midpoint has x=(20,1/10), whose Brier is 80402/44521>3/2. These endpoints are outside the required cone, and the common sublevel bound fails at their midpoint.

### Convex sublevels do not imply a convex loss

For four classes let every competing logit difference be t<=0 and q=exp(t). Then

\[
 B(t)=12q^2/(1+3q)^2,\qquad
 B''(t)=24q^2(2-3q)/(1+3q)^4.
\]

For 2/3<q<1 the second derivative is negative even strictly inside the cone. Fixed-threshold quasiconvexity therefore must not be described as convexity of the loss or its joint epigraph.

### Nonlinear parameter paths invalidate the halfspace inference

In a binary example set the true logit to zero and the competing logit to u(theta)=-1+theta-2theta^2. Parent theta=0 has u=-1, while candidate theta=1 has u=-2 and lower Brier. The whole parameter path remains in the cone. Nevertheless u'(0)=1, and binary Brier is strictly increasing in u, so the parent parameter derivative in the candidate direction is positive. The missing hypothesis is an affine logit path.

## Degenerate cases and operational ties

For finite logits and K>1, Brier is positive; beta=0 has no finite-logit feasible point, although zero is an attainable infimum in an infinite-confidence limit. Beta<0 gives the empty set. Coordinatewise monotonicity gives the cone maximum (K-1)/K at x_j=1 for every competitor, so beta at least that value admits the whole cone. For K=1 the loss is identically zero.

A first-index argmax implementation needs strict inequalities z_y>z_j for j<y and weak inequalities z_y>=z_j for j>y. The mathematical closed cone alone allows ties that the implementation may resolve against y. Operational retention therefore needs the actual tie convention and exact or certified margins.

## Conclusion

The fixed-threshold convex-sublevel theorem, downward-closure proof, and auxiliary exponential/SOC representation are valid. The individual gradient halfspace is a necessary condition only for the stated exact-parent-threshold, pointwise, affine-logit, cone-restricted Brier-retention problem. It does not certify finite-step success, average-loss retention, candidate-occupancy NDU improvement, or exclusion of a primary CE-only repair. No scientific data or new numerical work was used, and no novelty claim is made.
