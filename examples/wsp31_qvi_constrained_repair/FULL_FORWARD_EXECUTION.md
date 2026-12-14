# WSP31 full-forward execution supplement

This document completes EXECUTION_CONTRACT.md before any actual WSP31 model
evaluation. Historical v1/v2 source and receipts remain unchanged.

## Scope and data

Both public original checkpoints are fixed cases, in order: trained_raw then
trained_anchored_folded. Each has 166 binary64 parameter words in 1,526 bytes.
Only the final physical 90 words are editable. The first 806 bytes must match
the parent exactly. This experiment does not modify a production checkpoint,
perform a live rollback, train hidden parameters, or establish global NDU
optimality.

The scientific inputs are fourteen previously public, immutable GitHub files,
bound by commit, bytes, and SHA256. Their training archives contain the original
7,494 train-only rows and original 5,999 fit / 1,495 development split. The
unchanged original loader validates selected checkpoint exports and retained
development fixtures, but retained predictions do not choose R or E.
The official 3,498-row test has prior exposure; WSP31 neither deserializes nor
scores it. Development is optimization/protection data, not independent
validation.

Private historical feature_cache/per_sample archives are not scientific inputs,
are not uploaded to Colab, and are not needed to run the experiment. A separate
post-execution comparison on ROG may describe differences from historical
predictions. Such differences cannot change selection, tau, radius, candidates,
gates, or the original ten-arm results.

## Full forward and fixed selection

The original numpy_oracle.py, data preprocessing, split order, 80 time steps,
and batch size 64 are source-bound. Each full evaluation runs fit first, then
development, using 94 + 24 = 118 actual calls to the original oracle. There are
at most two baseline and two conditional candidate evaluations: at most 472
batch calls and 29,976 evaluated examples. No backward pass or test call is
authorized. Feature-cache replay does not count as full model evaluation.

For each parent, R is every row the new platform's actual full baseline predicts
correctly, pooled over the two fixed splits. E is the incorrect fit row with the
smallest original 7,494-array row id. If none exists the case is NO_TARGET.
No parent shares another parent's R, E, hidden features, or affine constraints.

As an additional predeclared qualification, the first-max argmax of exact
Fraction arithmetic on all 7,494 returned F64 feature/head words must match
the actual baseline argmax. This never replaces the baseline selection.
Disagreement yields BASELINE_EXACT_FLOAT_DISAGREEMENT and stops that case;
it is not a proof of domain unreachability.

## Solver and serialized gates

The unchanged mathematical domain is physical Linf radius 1 and tau=2^-20.
Each case receives at most one 30-second LP and, only after exact reachability,
one 30-second identity-Hessian QP. At most four h.run calls are permitted. Every
attempt, actual h.run count, returned status, and certificate is recorded.
No retry, warm start, new target, coordinate transform, tolerance relaxation,
or epsilon repair is allowed.

The LP maximizes a signed free margin. Delta=0 and t=min(original target margins)
always give a real feasible point. Infeasible/unbounded solver status alone
therefore does not prove the fixed tau target unreachable. Only an exact dual
upper bound U<tau proves unreachability in the specified R/E/box domain.
Without that bound or an exact reachability witness the result is unresolved.

The conditional QP minimizes one half of the physical squared norm at fixed
tau; it is not lexicographic maximization of the LP margin. Its sole candidate
is encoded and reloaded before checks. Every component of actual delta is
Fraction(new_F64_word)-Fraction(parent_F64_word). The original exact_qp_lower
from assembly is passed directly to primal and dual checks. The solver's
upward-rounded RHS never becomes the original mathematical RHS.

All original rational protection/target/box inequalities must hold for actual
delta. The exact gap must lie in [0,2^-30]. A nonzero gap is a conditional
suboptimality upper bound, not an exact optimum certificate. For a valid
nonnegative gap, twice the gap bounds squared distance to the unique minimizer.
Exact optimality is claimed only for zero gap. Failure retains the original
parent and all available evidence without generating another candidate.

## Actual candidate acceptance

Only a candidate passing exact serialized constraints and the minimum-norm
gap gate receives a full candidate evaluation. On the same complete split
batches, every physical feature word must match the baseline. Every R label
must remain the same, every R cross-entropy must be <= its baseline value
with epsilon exactly zero, and E must be correct.

Passing implies at least one additional correct prediction in the pooled
exposed fit/development rows. It does not imply improved loss on every
previously incorrect row, unseen generalization, better trading returns,
or a global NDU guarantee. Fit and development accuracy, CE, Brier,
wrong-to-correct/correct-to-wrong counts, and complete loss changes are reported.
No post hoc metric changes acceptance or selects a different case.

## Runtime and interpretation

Actual execution requires the qualified Python 3.12.x / NumPy 2.3.5 /
SciPy 1.17.0 / HiGHS 1.8.0 profile, exact solver extension hash, one CPU
affinity, and one-thread BLAS/OpenMP settings established before Python import.
The numerical runtime profile is captured; version equality is not a
bitwise-platform equivalence proof.

The inner experiment deadline is 1,800 seconds; the external compute wrapper
must impose a finite hard limit as recorded in its own launch receipt.
The experiment requests one CPU and at most 4 GiB RAM. A timeout is a recorded
incomplete experiment, not permission to retry or discard partial evidence.
Source fetching/setup belongs to transport accounting and is not a model
forward or a science retry.

FIXED_CASES_OBSERVED and controller exit zero mean both fixed cases produced
reports. Individual cases can be rejected, unresolved, or execution errors.
Acceptance is read from each case's status and accepted field. Only allowlisted
audit summaries are public; parameter arrays, solver vectors, and per-sample
records remain in a distinct private output directory. No live model changes
occur, so keeping the immutable parent is not reported as live rollback.
