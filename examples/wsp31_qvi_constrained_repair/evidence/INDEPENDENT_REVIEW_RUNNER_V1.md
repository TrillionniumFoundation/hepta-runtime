# WSP31 independent review of the frozen actual runner

**Status: passed for the declared static runner/protocol scope. No actual QVI
case has been run by this reviewer.** Protocol SHA256:
f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57.
An independent read-only check verified all 15 source and 17 qualification-file
hashes. Original data/split/source bindings and the control qualification seal
also match. This review added zero model, solver or native calls.

## Data, complete forward and fixed case selection

The original public train-only archive has 7494 rows, with the unchanged 5999
fit / 1495 development split. The unchanged loader validates parent exports
and retained public development fixtures. Those retained predictions do not
select R or E. The old private feature/per-sample archive is not an input; the
official test loader is not called. Development is optimization data, not an
independent holdout.

For each fixed parent, the actual original oracle runs fit then development in
batches of 64: 94+24=118 calls per full evaluation. R contains all rows correct
in that parent's newly computed baseline. E is the wrong fit row with minimum
original row id. Selection is not reused between parents or changed on failure.
The additional all-7494 exact-affine argmax check is a qualification gate;
BASELINE_EXACT_FLOAT_DISAGREEMENT does not prove domain impossibility.

## Mathematical and stored-word checks

The signed-margin LP has constraints
\(C_Rd\ge0,\ m_E+A_Ed\ge t,\ |d|_\infty\le1\), with t free.
The real point \(d=0,t=\min m_E\) is always feasible. Numerical infeasible or
unbounded status alone therefore cannot establish unreachability. Only the
verified exact dual upper bound \(U<\tau\), \(\tau=2^{-20}\), closes that claim
inside this R/E/box domain. When neither an exact upper certificate below tau nor an exact
reachability witness is available, the result remains unresolved.

A reachable case gets one identity-Hessian QP minimizing
\(\frac12\|d\|^2\) at fixed tau. It is not a lexicographic maximum-margin QP.
The sole candidate is written, reloaded, checked for the immutable 806-byte
prefix and complete encode/decode identity, then tested using
Fraction(new saved word)-Fraction(old saved word).

The original exact_qp_lower from assemble is passed directly to primal and
dual checks. The upward-rounded numerical RHS is not substituted. For every
row/box face written as \(Dd\ge q\), any \(\mu\ge0\) gives
\(g(\mu)=\mu^Tq-\frac12\|D^T\mu-c\|^2\). The source uses original q and the
reloaded actual delta for the primal objective. A valid gap in [0,2^-30] is a
suboptimality bound; a nonzero gap is not exact optimality. The squared-distance
bound 2*gap is emitted only for a valid nonnegative gap, as required by strong
convexity on the declared feasible set.

Only a serialized candidate passing those exact gates receives a full original
candidate forward. Every physical-feature word must match its baseline, all R
labels must remain correct, each R cross-entropy must be no greater with epsilon
exactly zero, and E must be corrected. Acceptance implies at least one more
correct prediction in the pooled exposed rows. It does not imply improved CE
or Brier on unprotected wrong rows; the runner reports those changes and full
split metrics rather than silently selecting another metric.

## Qualification and budget accounting

The existing v1/v2 solver receipts are retained, not repeated. The new control
qualification ran once with eight toy checks and passed: original-row target
selection, exact first-index tie, an accepted repair, one-ULP protected CE
rejection, feature-bit rejection, protected-label rejection, row-order rejection
and budget refusals. It used Python 3.14.4 / NumPy 2.3.5 for control semantics
only, with zero actual QVI/data/solver calls. Actual science still requires the
previously qualified Python 3.12.x / NumPy 2.3.5 / SciPy 1.17.0 / HiGHS 1.8.0
extension identity.

The controller fixes two parents, at most two baselines and two conditional
candidates (472 oracle batches, 29976 examples), two LPs and two conditional QPs,
each solver limited to 30 seconds, one CPU and one-thread BLAS/OpenMP settings.
It records actual h.run counts separately from stage attempts. The inner
deadline is 1800 seconds; the transport must impose its own finite hard limit.
There is no retry, target replacement, warm start, coordinate transform or
post-result tolerance repair.

FIXED_CASES_OBSERVED and controller exit zero mean the cases produced reports.
They do not mean either edit was accepted: case status and accepted fields are
authoritative, including unresolved, rejected and CASE_EXECUTION_ERROR results.

## Scope and remaining execution obligation

This is a source/protocol review, not evidence of successful model repair.
The outer launcher must pin this protocol, the qualified runtime and resource
limits, then preserve the sole attempt and all partial evidence. Rejected
private candidates leave the original checkpoint untouched. That is not a
claim of live production rollback.

No new gradient baseline or unseen test is introduced here. Existing ten-arm
results remain historical comparisons; exposed-data repair cannot establish
unseen generalization, universal superiority to training, trading gain, global
NDU optimality, a full 166-word repair or a native HIA model forward.
