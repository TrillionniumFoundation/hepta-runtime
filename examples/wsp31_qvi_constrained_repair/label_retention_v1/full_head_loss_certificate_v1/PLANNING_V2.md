# Planning from the full-head proof, revision 2

Status: pure proposal; zero new data scans, covariance calculations, loss derivatives, solvers or candidates. The mathematical core is CE_BRIER_DERIVATION_V2.md, SHA-256 fd230ef7dad5f8bd9a56b5ac4d12a0a43a3739aea5fedebc4433b426647d3f1d.

## Covariance is a metric, not a per-row quality guarantee

For the augmented nine-dimensional features, register C_R=(1/|R|)sum_R phi_i phi_i^T before observing a new candidate. With eta>0 fixed in advance, M=C_R tensor I_10+eta I_90 is positive definite. It measures mean output response, not every row's CE/Brier or the NDU global return.

For consistent equalities B d=b, the unique M-metric projection of seed d_0 is
\[
d^*=d_0+M^{-1}B^T(BM^{-1}B^T)^\dagger(b-Bd_0).
\]
For inequality constraints, a proposed active-set solution is optimal only after all primal constraints, multiplier signs, stationarity and complementarity are verified. The formula does not solve nonlinear CE/Brier constraints by itself. A changed Hessian requires an appropriate primal/dual audit; an identity-Hessian certificate cannot simply be relabeled.

A rigorous quadratic gap bounds distance in the M norm. Euclidean distance also needs a certified lower eigenvalue, for example eta. Serialize once and use the actual reloaded displacement for any physical acceptance; neither an ideal projection nor its exact-arithmetic optimum is an accepted checkpoint.

## ALTER: primary-source comparison

Primary source: Li et al., Learn, Then Edit: LLM-Agent Weight-Space Programming for Continual VLA Learning, arXiv:2612.16706v1, submitted 10 December 2026.
https://arxiv.org/abs/2612.16706
https://arxiv.org/html/2612.16706v1

ALTER edits a previously trained LoRA update using new/guarded input second moments. In our input-by-output orientation its ridge form is
\[
D^*=(C_n+sC_g+\mu I)^{-1}C_nD_S.
\]
Its optimality is for a covariance-weighted quadratic response proxy, not protected per-row CE/Brier or global task return. Its brief names the operator, and the paper reports a simple strength rule performing similarly to the agent. We have not reproduced its robot experiment or held-out results. The complete pipeline includes prior LoRA training; only editing avoids further gradient training.

An anisotropic ridge map could leave the blocked old ray, but its target/box/quality feasibility here is unknown. No strength sweep or global guarantee follows from the analogy.

## Derivatives versus training

Analytic g_i and b_i are derivatives of the ten-class head loss on retained features. They do not backpropagate through QVI state dynamics and do not constitute SGD/Adam training. They are nevertheless derivative-based planning. Report analytic derivative rows separately from zero BP/training calls; do not describe this proposal as completely derivative-free.

A head-only result cannot establish repairs to state construction, first passage/reset, belief or continuation dynamics. Their parameters and the recorded features remain fixed.

## Additional machine boundary for Brier

From the proof's notation, |B'(z;v)|<=2 range(v)<=4||v||_infinity. Brier is therefore 4-Lipschitz in logit infinity norm. A sufficient machine comparison needs the real Brier increase plus 4 times both endpoint logit-error envelopes and both Brier-arithmetic-error envelopes to be nonpositive. No such runtime error envelope has been established here. Do not infer it from CE errors or a few observed matches.

## First finite numerical protocol: an outer certificate only

The most informative next question is whether joint CE/Brier necessity excludes the anchored 90-dimensional head, while also extracting a separately scoped CE-only bound at the original R/E/radius/tau. No new checkpoint or forward is needed. Brier gradients reuse the same parent probabilities, without additional exponent calls.

Use the existing anchored baseline NPZ, original selection, parent, frozen protocol and head-layout source identities. The original train/test loader is not needed. Reuse the 16 audited exact-parent exponent records only when the parent/feature/source identities match. Their probabilities depend on the parent logits, not the old direction. A failed reuse binding stops the attempt; it does not authorize an extra scan.

Proposed one-attempt budget:

| Work | Ceiling |
|---|---:|
| Protected rows / original E rows | 6,792 / 1 |
| Original R pairwise comparisons / target margins | 61,128 / 9 |
| Original feature/label/ID/prediction/correct NPY payloads | 10 |
| Distinct retained rows numerically accessed | 6,793 |
| Reused exact-parent probability vectors | 16 |
| New exact-parent R probability vectors | 6,776 |
| New exponent enclosures | 67,760 |
| CE analytic gradient rows / eligible Brier gradient rows | 6,792 / at most 6,792 |
| Rational CE cuts / eligible Brier cuts | 6,792 / at most 6,792 |
| Signed LP solves / variables | 1 / 91 |
| Exact dual-bound reconstructions from the same LP | 2 |
| QP/QCQP solves, candidate encodings, model calls, test rows | 0 |
| Covariance calculations in this minimal phase | 0 |
| CPU / memory | 1 / 4 GiB |
| Inner / outer hard time limits | 1,800 / 2,400 seconds |

The large time limits are ceilings, not required runtime. Work exits as soon as it finishes.

For each R row, derive probabilities from rigorous exponential and normalizer intervals. Form intervals for CE class coefficients p_j-1_{j=y}. Brier class coefficients are
\[
 2p_j[p_j-1_{j=y}-(\sum_k p_k^2-p_y)].
\]
Standard signed interval arithmetic encloses this polynomial. Apply the feature sign correctly.

Use a fixed 192-bit dyadic grid for each class-coefficient midpoint, rounding downward; retain a proved component error covering both interval endpoints and that quantization. Ghat is the feature outer product with these ten class coefficients. Round the nonnegative RHS rho*||phi||_1*sum(class errors) upward to the same grid. This keeps the original certificate's coefficient/RHS arithmetic dyadic and accounts for every approximation. It does not use a floating gradient with zero slack.

A Brier necessary cut is eligible only after all exact parent true-class margins are proved nonnegative. Saved floating prediction alone is insufficient. If that premise or Brier enclosure cannot be certified, omit only that Brier cut and record the reason; retain the row in R with its CE and label constraints. No replacement sample is permitted. A missing required CE enclosure, input binding or budget stops before the LP rather than dropping a CE row.

Assemble the original label closure, fixed E inequalities, box, every CE cut and all eligible Brier cuts. Maximize the same signed target margin t once. Reconstruct U_CB from rational lambda/nu/mu_C/mu_B and the original rational coefficients/RHS. From the same multipliers reconstruct U_C_dropB with mu_B set to zero; no second solve. U_CB<tau excludes only the stricter ideal joint domain. Only U_C_dropB<tau gives a CE-only exclusion. If neither bound excludes, report unresolved. A numerical primal point is not a safe edit, and missing qualified multipliers or solver qualification never implies infeasibility.

No new logarithm or entropy implementation is needed for this interval-gradient option. The Fenchel/KL CE certificate in the mathematical core is an alternative to register separately, not a second unbudgeted solve. The exact restricted Brier exponential-cone/SOC formulation is also future solver work, not an ordinary HiGHS QP.

Source freeze, independent review, legal input transport/storage admission and a separate GO remain prerequisites. The currently offline workspace and ROG storage problem do not affect this derivation; they still block any unprepared execution. Do not revive retired provider requests or bypass route capability checks.

## What follows if the outer bound does not exclude

No safe repair is established by a non-excluding bound. A subsequent planner must be registered before new candidate feedback:

1. A qualified convex QCQP/SOCP can optimize a metric subject to the sufficient CE/Brier quadratic bounds, original E/label/box conditions. Current ordinary HiGHS QP support is not that QCQP. An empty sufficient inner domain is not full-domain infeasibility.
2. A fixed one-shot covariance projection or ordinary QP may supply a proposal. It must pass separate exact loss enclosures, actual word encoding, cached strict gates and the original conditional full forward. No scale/row/target retry follows a failure.
3. Additional rational Fenchel supporting planes may strengthen a dual exclusion, but their anchors, precision and solve count require a new bounded protocol. Do not generate cuts indefinitely after looking at outcomes.

The frozen primary and separately reported secondary gates retain their original roles. Protected per-row quality is never replaced by mean quality. Different paper objectives and masks can make damping useful elsewhere while our old ideal ray is blocked; those are different feasibility questions.

No covariance, full-head cut matrix, LP bound, new direction, machine-error bridge or accepted repair has yet been computed under this proposal.
