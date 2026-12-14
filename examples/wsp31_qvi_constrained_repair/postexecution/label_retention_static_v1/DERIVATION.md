# WSP31 successor: label-retention domain

Status: STATIC_PROPOSAL_FOR_ROOT_REVIEW_NOT_EXECUTED. This document is a mathematical/protocol proposal, not an executable source seal or a new experiment.

Repository base: TrillionniumFoundation/hepta-runtime, e96f0cd880bf7167ce640ade578d157117b53198. Root owns publication and dispatch.

## Completed evidence and its scope

The unique request wsp31-qvi-repair-kaggle-20261214-5177-v1, provider hc-95866511ee48fc42e03aa05595d087d2b24fce9a, kernel 152127163 version 1 completed both fixed cases. Each was DOMAIN_UNREACHABLE_CERTIFIED under the original monotone-margin domain. Actual work: 2 full baselines, 236 original-oracle batches, 14,988 examples, 2 LP calls, 0 QP calls, 0 candidate encodings/forwards, 0 backpropagation, 0 test access, 0 live-model writes. Science wall time: 213.452781069 seconds. Producer audit: 19 checks plus aggregate flag. Independent review: 26 metadata checks plus static review of root's separate stdlib/Fraction reconstruction. These are not extra model/solver runs.

Original R sizes are 5,629 raw and 6,792 anchored, each defined by its own actual original-oracle baseline. E is original fit row ID 0 for both. Development is exposed optimization data.

The old domain protects all true-versus-rival margins of every originally correct row. In exact logits this is sufficient for corresponding CE nonincrease, but not necessary for original-label retention or CE/Brier preservation. Neither negative result proves every physical-head edit is useless.

## Exact coordinates

Only the final 90 binary64 words of each 1,526-byte parent may change. Head shape is 9 by 10: eight physical features and bias, ten classes. Prefix 806 bytes stays identical. No gauge, reparameterization, dynamics edit or normalization.

Interpret parent words as exact rational theta. For row r, true class y and rival j, c_(r,j) contains augmented feature (x,1) in class y and its negative in class j. C stacks the nine comparisons for every original R row. A stacks E's nine comparisons.

  m_R = C theta; m_E = A theta; rho = 1; tau = 2^-20.
  delta_actual[i] = Fraction(encoded_new_word[i]) - Fraction(parent_word[i]).

All exact primal/dual/gap checks use this serialized update and the original exact RHS. The floating optimizer update is only a proposal.

The retained WSP31 qualification found exact-affine first-argmax equal to actual original-oracle predictions on all 7,494 rows for each parent. This qualifies R/E, not every future machine edit.

## Closed labels and first-argmax

Old domain:

  D_mon = {delta : ||delta||inf <= 1, C delta >= 0}.

New closed domain:

  D_closed = {delta : ||delta||inf <= 1, C delta >= -m_R}.

NumPy first-argmax picks the smaller class index at a tie. For true class y:
- j < y requires exact margin > 0.
- j > y permits exact margin >= 0.

Hence, in exact affine arithmetic, D_mon subset D_firstmax subset D_closed. The closed domain guarantees only that y is among the maxima. A zero margin against a smaller-index rival may fail the actual label gate. An arbitrary strict epsilon defines a narrower domain; its failure cannot establish whole-label impossibility.

The signed LP maximizes t with

  C delta >= -m_R;
  A delta - t*1 >= -m_E;
  -1 <= delta_i <= 1.

Do not impose t >= 0. Delta = 0 and t <= min(m_E) are a real feasible point. Numerical infeasibility alone is not an exact certificate.

A rigorously verified U < tau proves failure of the closed exact-affine domain at the declared target margin. It does not automatically exclude machine-only label preservation near floating ties.

## Existing dual, reused without a solve

For lambda >= 0, sum(lambda)=1, and nu >= 0, define

  q = A^T lambda + C^T nu;
  beta = lambda^T m_E;
  Q = ||q||1.

For C delta >= -s and ||delta||inf <= rho:

  t <= beta + nu^T s + rho Q.

Proof: target constraints give t <= beta + lambda^T A delta. Retention gives lambda^T A delta <= q^T delta + nu^T s. Box support gives q^T delta <= rho Q.

For s = alpha m_R and S = nu^T m_R = q^T theta - beta:

  U(alpha,rho) = beta + alpha S + rho Q.

Root independently reconstructed these exact quantities from retained words and multipliers. Rounded display values:

| Quantity | Raw | Anchored |
|---|---:|---:|
| Nonzero nu comparisons | 34 | 58 |
| Nonzero lambda | 1 | 1 |
| Q | 0.005614641833091887 | 0.009065803454029171 |
| q^T theta | 0.027364485210599584 | 1.2944775790252905 |
| U(0,1) | -0.8546720298683418 | -0.1032944022994836 |
| U(1,1) | 0.03297912704369147 | 1.3035433824793197 |
| Necessary rho at alpha=0 | 153.22217355082904 | 12.393954931583236 |
| Necessary alpha at rho=1 | 0.9628478224665422 | 0.07342378566413121 |

Both U(1,1) >= tau; the old dual cannot exclude the new domain. It does not establish feasibility.

For Q>0, the old monotone domain requires rho >= (tau-beta)/Q. For S>0 and rho=1, the relaxed family requires alpha >= (tau-U(0,1))/S. These are necessary, not sufficient. No radius/alpha scan was run or proposed. Alpha is a uniform permissible relative margin decrease, not the actual decrease of every comparison or an average decrease.

The 34/58 nonzero nu values support a sparse separating certificate. They are comparison counts, not necessarily distinct rows, independent constraints, defective neurons or causal circuits. q is a combined obstruction in this fixed feature/head geometry. Private vectors remain private.

## Parent interpolation and why it is disabled here

Suppose delta_c belongs to D_closed and every target margin a_j=(m_E+A delta_c)_j is positive. For 0<epsilon<1 let delta_epsilon=(1-epsilon)delta_c. A protected comparison against a smaller-index rival has positive parent margin and nonnegative candidate margin, so its interpolated margin is positive. Every other protected comparison stays nonnegative. Box and norm do not increase. Sufficiently small epsilon keeps E's margins positive.

Thus the exact first-argmax set is dense in D_closed along segments toward the parent. The supremum of the continuous minimum-target-margin objective is equal on the two sets. Attainment of a boundary threshold remains distinct.

Our threshold is fixed tau, not simply positive. Write b_j=(m_E)_j. If b_j<tau<a_j, preserving tau requires

  epsilon <= (a_j-tau)/(a_j-b_j)

for each such j. If a_j=tau while b_j<tau, no positive epsilon works.

At a nonzero minimum-norm feasible QP optimum, if all target constraints that worsen toward the parent had positive slack, a small move toward the parent would preserve the constraints and decrease the norm, contradicting optimality. Some such target boundary must obstruct this move. Universal post-mixing is therefore not a free way to retain both tau and the exact optimum.

First successor decision: interpolation is THEORY-ONLY, DISABLED. No epsilon search, retry, tau reduction or post-failure second candidate. A future protocol could predeclare one dyadic epsilon, require exact positive slack, and recheck encoded delta, primal feasibility, gap and actual metrics. That would be separate science. Interpolation guarantees neither CE nor Brier nonincrease.

## Floating boundary and conditional conservative envelope

Separate exact affine domain, encoded-word exact feasibility, and actual oracle gates.

A machine-label impossibility claim needs an actual error envelope. Conditional on qualified standard binary64 dot-plus-bias arithmetic, round-to-nearest, gradual underflow, no overflow, and at most 17 rounding operations per dependency path, define u=2^-53 and gamma17=17u/(1-17u). Over the physical box:

  e_(r,k) =
    gamma17 * (sum_(l=1..8) |x_(r,l)|*(|theta_(l,k)|+rho)
               + |bias_k|+rho)
    + 17*2^-1074/(1-17u).

The subnormal term is conservative under these assumptions. Compute the envelope itself using exact or outward-rounded arithmetic. A different operation graph, precision, rounding mode or flush-to-zero behavior requires a valid replacement bound.

Pair error is e_(r,y)+e_(r,j). Actual machine label retention implies the necessary exact-affine condition

  C delta >= -m_R - e_R.

The same dual then yields a necessary outer-domain bound

  U_machine_outer = U_closed + nu^T e_R.

Only a qualified envelope and corrected U_machine_outer<tau could exclude that machine-retention outer domain for the exact target threshold. A runtime profile or a successful baseline replay is not a universal proof for arbitrary edited words.

This proposed first successor does NOT activate a machine-envelope certificate. Negative certificates are labeled for the exact closed domain. Candidate acceptance still requires actual full-forward gates. Missing universal floating qualification is a scope limitation, not a numerical epsilon repair.

## Proposed finite experiment

Reuse both exact WSP31 baseline NPZ/selection files; do not run new baselines. Verify archive/member/source/parent/dependency hashes before loading. R/E and row order remain those of the completed original run. Do not shrink R, pool parents, reselect E, change rho/tau or use historical test results.

Per parent, raw then anchored:

1. Validate finite arrays, dimensions, row order, original exact-affine qualification, prefix and all identities.
2. Assemble the signed closed-label LP with separately retained exact original RHS.
3. At most one LP call. Exact U<tau gives EXACT_AFFINE_LABEL_CLOSURE_UNREACHABLE_CERTIFIED. Missing usable certificate or exact feasible witness gives UNRESOLVED, not impossibility.
4. Only an exact witness meeting the original fixed-tau constraints permits one QP:

     minimize 1/2 ||delta||2^2
     subject to C delta >= -m_R,
                A delta >= tau*1 - m_E,
                ||delta||inf <= 1.

5. Encode one candidate, read its bytes back, derive delta_actual, then check prefix, finite words, box and every exact original constraint.
6. Compute original-QP primal, dual lower bound and gap with the original exact RHS and serialized delta. Gate: valid nonnegative gap <= 2^-30. A positive gap is a conditional suboptimality bound, not exact optimality. A feasible candidate with valid dual lower bound has squared distance to the unique exact minimizer at most 2*gap.
7. Only then run the original full oracle for that candidate, fit then development, batch64. Affine-only replay or cached logits cannot replace this acceptance forward.
8. Gate or reject. Rejection retains the parent; no alternate target, radius, tau, mix, algorithm or second candidate.

Binary64 features are exact matrix coefficients. Preserve exact rational RHS separately. Downward RHS rounding can give an LP outer numerical relaxation; upward RHS rounding can give a conservative QP proposal. Neither replaces checking the original exact constraints. Failure of the stricter numerical QP does not certify original-domain emptiness. No acceptance epsilon is permitted.

Maximum new science: 2 LP, 2 conditional QP, 4 total HiGHS h.run, 2 conditional candidate forwards, 236 original-oracle batches = 2*(ceil(5999/64)+ceil(1495/64)), 14,988 candidate examples, 0 baseline forwards, 0 gradients, 0 test/holdout rows, 0 live writes. Inner wall limit 1,800 seconds. Freeze transport setup/child/provider limits separately before dispatch.

All changed assembly/certificate/controller/gate source must be sealed and independently reviewed. Existing v1/v2 qualifications remain original evidence and cannot be relabeled as qualifications of changed code. This document does not claim that successor execution source is implemented or qualified.

## Proposed actual quality gates

Use the original pinned loss/reduction calculation on the same rows. All values must be finite; comparison epsilon is zero.

- Checkpoint prefix806B and physical-feature words unchanged.
- Every R row keeps its original first-argmax label.
- Fixed E row0 becomes correct.
- Fit correct count >= baseline+1; development correct count >= baseline.
- Each R row's CE <= baseline.
- Each R row's Brier <= baseline.
- Fit mean CE and mean Brier each <= baseline.
- Development mean CE and mean Brier each <= baseline.
- Encoded-head exact constraints and original-QP gap gate passed.

Provenance: completed WSP31 v1 gated R labels, R per-row CE, feature identity and E correction. It reported Brier and all-row loss changes but did not gate them. R per-row Brier and split-mean CE/Brier above are NEW PROPOSED gates, not retroactive v1 claims.

Labels plus E guarantee at least one more correct fit row and no loss of original correct development rows, but do not prevent previously wrong rows' CE/Brier from deteriorating. The new split-mean gates address aggregate losses. Such gates can reject a geometrically feasible minimum-norm candidate; rejection does not prove every quality-preserving edit is impossible.

Report every gate separately, per split: correct-to-wrong, wrong-to-correct, losses/differences, changed feature words, exact primal violations and exact gap. Controller exit0 or completed observation status never substitutes for accepted=true.

## Optional HIA validation bridge

Reserve a separate, fixed validation after a scientific candidate exists. It does not choose or modify the candidate, affect LP/QP selection, or block implementing the weaker LP. HIA results remain separate from the scientific acceptance gate.

The qualified WSP28 row kernel computes rhs - sum(a_i*d_i). To validate m+c*delta-tau>=0 choose positive
  s >= max(1, max_i |c_i|, |m-tau|/256),
and pass
  rhs=(m-tau)/(16s), a_i=-c_i/s, d_i=delta_i/16.
Then the exact kernel expression equals (m+c*delta-tau)/(16s). Its domains satisfy |d_i|<=1/16, |a_i|<=1 and |rhs|<=16.

A fixed dyadic s and rigorous outward Fraction encoding must account for coefficient, RHS and scaled-delta conversion errors. The normalized signed expression must not be fed with the opposite sign. If the conservative HIA result rejects a row, that alone is not mathematical infeasibility or scientific failure. First-max and actual floating forward remain separate. The bridge needs its own source/finite budget freeze if activated; no HIA execution is authorized here.

## Cloud inputs and historical comparison

Public original source/checkpoint/train-only input URLs remain usable under their frozen identities. The NEW WSP31 retained baseline arrays/selections are private. A future run needs an explicitly supported protected input or same-version provider-output route. The original Kaggle output identity is a possible source only if formally supported and pinned. Never embed private arrays in public code/Git or opaque source strings to bypass transport restrictions. Minimal new transfer consists of the two required baseline NPZ and selection files plus their manifests; no old private qvi90 archive.

Colab/Kaggle remain preferred. This static proposal does not evaluate/plan/execute. Unknown WSP27 requests remain untouched.

The historical qvi90 archive comparison is post-execution description only. It cannot affect R/E, tau/rho, gates, budget or case order. Do not deserialize test arrays. A partial read or a hash remembered from earlier context is not a completed fresh comparison. Its status is recorded separately and it is not a scientific prerequisite for the proposed successor.

## Evidence and remaining work

Repository base with completed evidence and root/independent audits:
e96f0cd880bf7167ce640ade578d157117b53198.

Original science commit:
798e28c5a0717a40a89762629edbf7be85417296.

Original protocol SHA256:
f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57.

Public ZIP SHA256:
9d69f86e5d846c900e8bd57d4011570e49fae5f7bd4ab0ef82a8562b18b668ec.

Private ZIP SHA256:
041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe.

Producer audit SHA256:
ff1fb481b1b3d5a56a9beecd77ee1abb2fa54e4da4332a31df756e76aca97833.

Actual public publication manifest SHA256:
54a10845988f55f7cd4c746342b261f5446f066bce56b190b74098cba82e9a4b.

Remaining before dispatch: root approval of domain/gates/budget; changed source and finite qualification plan; exact source seal and qualification evidence; independent review; supported protected baseline input route; frozen request/transport; root publication and dispatch authorization.

This proposal resolves the interpretation of the old strong-domain negative certificate. It leaves the empirical value of a useful label-preserving edit unresolved.
