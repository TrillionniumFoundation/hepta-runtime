# Same-ray CE obstruction: a proposed exact diagnostic

## Purpose and current status

The completed single-midpoint phase has a fixed, preserved outcome: CACHE_PRIMARY_GATE_REJECTED. It passed exact serialized geometry and retained cached labels, improved the two split means, and failed the original R per-row CE condition on 3,609 rows. No original-oracle forward occurred. Its source was frozen in commit 4dad72e82fce74783a5b7ba20885f90732c3830a and its result SHA-256 is fc325cb686376d57d8dddf2745b354f0e675e9b109d35d3e548ffa2fc3945923.

This document proposes a diagnostic using only retained evidence. No derivative, exponential enclosure, new score, scale search or numerical experiment has been run for this proposal. The goal is to decide whether continuing to search the same ideal direction can satisfy the already fixed protected per-row CE rule. It does not change that rule or seek a new candidate.

## Exact affine family

Let f_i=(h_i,1) be the retained eight-dimensional feature vector with an appended bias coordinate. Interpret every stored F64 feature and parent head word as its exact dyadic rational value. Reshape the 90 head words as a 9 by 10 row-major matrix theta. Let delta be the first 90 F64 coordinates of the retained LP point, interpreted in the same exact way; ignore the LP's t coordinate.

Define
```
z_ij = sum_k f_ik theta_kj
d_ij = sum_k f_ik delta_kj
z_ij(lambda) = z_ij + lambda d_ij.
```

Here lambda ranges over real nonnegative values. This is the original ideal ray. It is not the slightly different displacement obtained after independently rounding 90 candidate words to F64.

For a protected row with label y, define the real-valued cross-entropy
```
L_i(lambda) = log(sum_j exp(z_ij + lambda d_ij))
              - z_iy - lambda d_iy.
```

Its first and second derivatives are
```
L_i'(lambda) = sum_j p_ij(lambda) d_ij - d_iy,
L_i''(lambda) = sum_j p_ij(lambda) (d_ij - mean_p(d_i))^2 >= 0.
```

The second derivative is a variance, so L_i is convex. The supporting-line inequality gives
```
L_i(lambda) >= L_i(0) + lambda L_i'(0).
```

Therefore a single protected row with a rigorously positive derivative g_i=L_i'(0)>0 proves
```
L_i(lambda) > L_i(0) for every real lambda > 0.
```

That one row blocks simultaneous per-row CE nonincrease along this ideal ray. No grid of scales, additional candidate or optimizer is needed to prove that statement. A nonpositive derivative, or an interval containing zero, does not prove that a useful scale exists. It is an inconclusive outcome for this particular sufficient obstruction.

The theorem concerns one direction. It does not exclude another direction in the 90-dimensional head, another state representation, another parent, or a different quality policy.

## Exact sign without evaluating a logarithm

For each row let s_j=z_j-max_k z_k, so s_j<=0, and a_j=d_j-d_y. The derivative has the same sign as
```
N = sum_j exp(s_j) a_j
```
because its denominator B=sum_j exp(s_j) is strictly positive. At least one s_j is zero, so B>=1. This avoids a logarithm and avoids division when certifying the sign.

If rational enclosures ell_j<=exp(s_j)<=u_j are available, define
```
N_lower = sum_(a_j>=0) a_j ell_j + sum_(a_j<0) a_j u_j,
N_upper = sum_(a_j>=0) a_j u_j   + sum_(a_j<0) a_j ell_j.
```
These are exact rational bounds. N_lower>0 is the certificate. A quantitative lower bound on the derivative is N_lower/(sum_j u_j). No positive tolerance is substituted for the strict comparison with zero.

## Proposed exponential enclosure

The plan fixes Taylor degree N=64 and dyadic precision P=256 in advance. It does not increase precision after observing an ambiguous result.

For x<=0, choose the smallest integer m>=0 with r=(-x)/2^m<=1. The proposed cap is m<=16; a larger input is recorded as range-inconclusive. The exact x=0 case returns [1,1].

For 0<=r<=1, let
```
S_N(r) = sum_(k=0)^N r^k/k!,
T_(N+1)(r) = r^(N+1)/(N+1)!.
```
Every later Taylor-term ratio is at most r/(N+2)<1. Consequently
```
S_N(r) <= exp(r)
       <= S_N(r) + T_(N+1)(r)/(1-r/(N+2)).
```

All terms and the tail bound are rational. Taking positive reciprocals gives a valid interval for exp(-r). Round its lower endpoint downward and its upper endpoint upward to the grid 2^-P. Perform exactly m squarings of the positive interval, rounding outward to the same grid after each square. Induction preserves containment, and the final interval encloses exp(x). Intersecting with [0,1] is valid because x<=0.

The dyadic floor and ceiling are integer division operations. No platform math.exp, NumPy exponential, unproved decimal rounding mode or floating-point epsilon is used by the sign proof. Approximate decimals may be generated solely for display after rational comparisons have decided the outcome.

The Taylor calculation itself remains exact Fraction arithmetic. A fixed rational bit-length ceiling and the process deadline will convert unexpected arithmetic growth into an incomplete/inconclusive diagnostic; they will not silently widen the evidence into a certificate.

## Two explicitly separate intercept conventions

The proposed diagnostic reports two mathematical families on the same fixed rows and direction:

1. **Exact parent-head intercept.** z is the exact feature-by-parent-head product above. This is the mathematical weight-space ray associated with the stored feature and parameter values.
2. **Retained machine-logit intercept.** z is the exact dyadic value of each stored baseline logit, while d remains the same exact feature-by-LP-direction product. This is a separate affine family anchored at the observed logit words.

The original NumPy head dot product may round differently from the exact parent-head product. The two conventions must never be silently substituted. A witness for one convention is reported only for that convention. Even a witness for both does not by itself prove a statement about every F64-encoded checkpoint.

The second family still uses the mathematical logsumexp of its intercept. The saved original CE value is the result of floating-point exp, reduction and log operations. It is not automatically equal to the real cross-entropy of those logit words.

## Fixed retained-evidence diagnostic budget

The proposal fixes the witness pool before reading derivatives: the first 16 original row IDs in ascending order from the existing fit protected_ce_increases list of the one rejected midpoint. This is disclosed post hoc diagnostic selection from already exposed evidence. It is not a new target, candidate selection rule or edit search.

Only the six fit NPY member payloads needed for feature, logit and label/identity checks are opened from the bound baseline NPZ. Only the 16 chosen rows are decoded numerically from those payloads. Original protected-set membership, row identity, correct prediction and loss-increase-list membership are checked against the existing selection and rejection receipts.

The maximum is 16 exact parent-head logit vectors, 16 exact direction vectors, 32 derivative rows under the two conventions and 320 exponential-enclosure calls. No derivative-based replacement of a witness row is allowed. All selected rows are reported, including ambiguous and nonpositive bounds. Finding one positive bound is sufficient for the corresponding ray obstruction; finding none is not a feasibility result. There is no second precision level or expanded row pool in this plan.

The future implementation must have one attempt, one CPU, 512 MiB, a 120-second inner deadline and a 180-second outer timeout. Source freeze and a separate root execution GO are still required. This proposal itself authorizes no numerical run.

## Physical F64 boundary

Rounding the parameter words produces
```
theta_F64(lambda) = round64(theta + lambda delta).
```
The rounding residual generally differs by coordinate. The machine head and the machine loss introduce additional arithmetic effects. Thus the realized path is neither the exact affine family nor a differentiable continuation of that family.

In particular, sufficiently small positive lambda can leave every parameter word unchanged. The machine CE then remains exactly unchanged although the ideal derivative can be strictly positive. This alone shows why the ideal all-positive-lambda theorem must not be advertised as exclusion of all F64 encodings.

A later, separately proven bridge could bound the logit error at each endpoint by eta_0 and eta_lambda, and bound the machine-loss evaluation error by r_0 and r_lambda. Real cross-entropy is 2-Lipschitz in the logit infinity norm because the L1 norm of softmax(z)-e_y is at most 2. Such bounds would give
```
machine_L(lambda) - machine_L(0)
 >= lambda*g_lower
    - 2*(eta_lambda+eta_0) - (r_lambda+r_0).
```
Only a strictly positive right-hand side would bridge an ideal obstruction to a machine CE failure for the stated lambda range. This proposal does not compute or assume those bounds. A BLAS error formula cannot be inserted without proving that its arithmetic assumptions cover the actual implementation.

The previously certified target-feasible ideal interval can later supply a positive lambda lower bound for a restricted real-ray statement. It does not automatically bound every serialized target-feasible candidate: parameter-rounding effects on the E constraints would also need their own proof. No such physical-exclusion claim is part of this diagnostic.

## Preserved conclusions

The midpoint remains rejected under the old primary gate. Its aggregate cached improvements remain observed facts. The original full oracle remains uncalled. The older LP result remains REACHABILITY_UNRESOLVED. A future positive derivative certificate would explain why another positive real scale on this same ideal ray cannot rescue the protected per-row CE requirement; it would not establish whole-head infeasibility, full-model quality, minimum norm, unseen performance or NDU global optimality.
