# Independent mathematical/code review of the supplied-law gate

Reviewed source snapshot: `vendor/robust_policy_guard.py`, SHA256
`9f6877a1ae641a0a1d438e4abfb0ba998c5e51f7be1e722dadf6e9de8485f6e2`.

## Finding

The gate is a valid **sufficient** finite-DAG policy-improvement test under its explicitly supplied interval model set. The proof does not establish that the set contains a real environment. Actual-model containment is a separate obligation. The implementation leaves `actual_model_containment_verified=False`, which is appropriate.

The result can be conservative: failure of the lower bound is not proof that a candidate is harmful. Independently minimizing the candidate Q bound and maximizing the baseline value can use different models, whereas an actual policy comparison uses the same model. Ignoring correlations between opposite terminal rewards or probabilities in different rows further enlarges the uncertainty set. These choices weaken acceptance but preserve soundness when the actual model is contained.

## 1. Box-simplex extrema

For successor values \(v_j\), fixed branch fees \(c_j\), and probability bounds \(l_j\le p_j\le u_j\) with \(\sum p_j=1\), the objective is linear:

\[
\sum_j p_j(v_j-c_j).
\]

Start with \(p=l\), then allocate remaining mass \(1-\sum l\) in increasing order of \(v_j-c_j\) for the minimum, decreasing order for the maximum, until each capacity \(u_j-l_j\) is exhausted. An exchange argument proves optimality: moving any available mass from a larger coefficient to a smaller one cannot increase the objective. The code sorts **value minus fee**, so branch-dependent costs are correctly included.

Validation checks nonnegative bounded intervals, unique strictly later children, row-simplex feasibility, exact Fraction types, finite graph/action/edge counts and nonnegative fees. Thus the optimizer has enough available capacity and exact rational arithmetic removes rounding ambiguity from the ordering and comparisons.

## 2. Baseline-value enclosure

Let \(\pi\) be the baseline. Reverse topological induction gives

\[
\underline V_\pi(s)\le V^M_\pi(s)\le\overline V_\pi(s)
\]

for every model \(M\) whose rewards and probabilities lie in the supplied intervals and whose fixed fees match the graph. The terminal case follows directly from reward bounds. At a continuation node, nonnegative probabilities preserve the successor bounds; minimizing/maximizing over the simplex can only widen the enclosure. `bounds` implements this recurrence.

The API `bounds` itself does not call `validate`; the public `guard` path does. External callers of standalone `bounds` must supply validated graphs. This is an API precondition, not a flaw in the guarded path.

## 3. Simultaneous accepted changes

For a proposed action \(a\), the code computes a lower bound on the value obtained by taking \(a\) once and following the **baseline** thereafter. It accepts only if

\[
\underline Q_\pi(s,a)-\overline V_\pi(s)\ge m,\qquad m\ge0.
\]

Therefore, in every contained model,

\[
A^M_\pi(s,a)=Q^M_\pi(s,a)-V^M_\pi(s)\ge0.
\]

Let \(\pi'\) use all accepted actions simultaneously and retain the baseline elsewhere. For each fixed contained model,

\[
D(s)=V^M_{\pi'}(s)-V^M_\pi(s)
=A^M_\pi(s,\pi'(s))+
\sum_j P^M_{\pi'(s)}(s,j)D(j).
\]

At unchanged states the advantage is exactly zero. At changed states it is nonnegative by the gate. Reverse DAG induction proves \(D(s)\ge0\) for **all** states, including the root. This is why downstream changes need not be applied one at a time.

The intervals returned for `baseline_root_interval` and `guarded_root_interval` may overlap or have seemingly unfavorable endpoints. The theorem is a pointwise comparison in the same model, not a comparison of two extrema possibly attained in different models.

## 4. Scope that must remain explicit

- The theorem applies to the finite rational graph, not automatically to continuum CTMCs, unknown decoder laws, native floating arithmetic, arbitrary recurrent hidden states, or NDU objectives.
- All legal states/actions affecting the declared guarantee must be included. Selected examples or root-only checks do not establish all-state preservation.
- The uncertainty set must be fixed without using a purported held-out outcome to tune its widths. A truth-assisted envelope is useful as an oracle control, but it is not a deployable uncertainty estimator.
- Fee uncertainty is not supported by this version: each edge has one exact nonnegative fee. A varying true fee violates containment unless the API and proof are extended.
- No explicit numerator/denominator bit budget is enforced. That is an operational resource-control gap for a future runtime, not a counterexample to the finite mathematical proof.
- The output is a policy over supplied states. Turning it into neural weights requires a separate compilation step and verification that the actual serialized head reproduces the guarded actions and retention conditions.

## 5. Mapping used by the follow-up

The real fit53 lawful state enumeration is stably reordered by tick so every child index is strictly larger. Illegal actions are removed from each local action list, and an explicit local-to-original action map is hashed. Both fixed proposals are checked against their action hashes from the first study before applying the gate.

Each original binary64 successor probability is first converted to its exact dyadic Fraction, then divided by the exact row sum. This changes the point law slightly when the original floating row did not sum to exactly one. The follow-up reports row-sum error, coefficient adjustments, and full-state value perturbations. Its exact certificate is attached to the normalized rational graph; the original floating executor is separately evaluated and is not silently relabeled exact.

This review found no contradiction in the gate's conditional theorem or its implementation of outcome-dependent fees. Actual fit53 results and containment findings are recorded separately in `RESULTS.json` and the follow-up report.
