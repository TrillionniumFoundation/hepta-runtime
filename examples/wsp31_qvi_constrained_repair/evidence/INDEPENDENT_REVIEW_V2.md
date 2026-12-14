# WSP31 v2 independent review: exact-bound and solver-readback qualification

**Status: passed for the declared synthetic core. The actual QVI execution runner remains separately reviewable.** This review read the frozen v2 adapter, certificate wrapper and qualification source, verified their SHA-256 bindings, and inspected the completed receipt. It ran no solver, loaded no QVI checkpoint, executed no model forward and performed no candidate selection.

The v1 source and its eight synthetic calls remain historical evidence. V2 adds four prescribed synthetic solver runs and six malformed-input refusals. Those are producer calls, not calls made again by this reviewer. The current receipt reports PASS and all six sealed source hashes match.

## Changes resolving the earlier review

The adapter now reads every declared option through `getOptionValue`, checks its API status, type and value, and reads the actually loaded model through `getModel`. Before `run`, it verifies minimization, zero objective offset, costs, column bounds, lower/upper row bounds, CSC dimensions/format/index structure and coefficient words. QP readback verifies all 90 identity-Hessian diagonal entries and their triangular storage when the 90-variable case is used; LP readback rejects an unexpected Hessian. The synthetic free-bound and signed-LP cases exercised the representation of infinite bounds and the actual backend's readback semantics.

There is one `h.run()` site, immediately preceded by a run counter. Adapter invocations that fail before that site are distinguishable from solver calls. Returned run status, model status, info validity, solution and dual validity, vector dimensions and finite-value flags are recorded separately. Exact certificates still determine mathematical validity; a solver success status alone is insufficient.

The v2 certificate wrapper requires matching dimensions and Fraction RHS values, rejects truncated bounds/multipliers and impossible infinite-bound orientations, and renames the old overbroad optimality field. An exactly feasible point with a valid nonzero gap has a suboptimality bound. Only zero gap warrants its exact-optimum flag. A separately fixed positive gap tolerance supports an approximate statement.

## Independent mathematical check

For the QP `min 1/2 ||d||^2 + c^T d`, with every row and finite box face represented as `D d >= q`, any nonnegative multiplier vector `mu` yields the lower bound

\[
g(\mu)=\mu^Tq-\tfrac12\|D^T\mu-c\|^2.
\]

The code constructs lower/upper box multipliers from the positive/negative column-dual parts, respectively. The signs agree with the displayed lower-bound inequality. Evaluating this expression with the original exact `q` is necessary. The new `q=1/3` case explicitly demonstrates that an upward-rounded numerical RHS must not replace it: the rounded-problem bound can exceed the original optimum. Its accepted certificate instead uses the original Fraction RHS and remains below that optimum.

For the max-margin LP, the retained comparison rows `C`, target rows `A`, original margins `m`, and box `|d_j|<=r` give

\[
t\le\lambda^Tm+r\|A^T\lambda+C^T\nu\|_1,
\quad \lambda\ge0,\quad \mathbf1^T\lambda=1,\quad\nu\ge0.
\]

The fixed truncation and common normalization in the source produce an admissible dual witness, if the positive target sum is nonzero. The v2 signed-LP case returns a negative optimal `t` and an exact upper bound of `-1/2`; it therefore checks that an unstated `t>=0` constraint was not introduced. This is a synthetic sanity check, not an infeasibility result for either QVI model.

## Evidence read, not rerun

The producer's four cases cover the factor of one half with free bounds, the original nonrepresentable RHS, the full 90-variable identity Hessian with lower-row/upper-column duals, and a signed-free 91-variable LP. All four report passed readbacks. Their three QP gaps are nonnegative and below the fixed `2^-30` threshold. Six malformed-input cases reject before a solver run. The receipt reports four `h.run` calls and zero QVI loads, forwards or optimizations.

The fixed backend is NumPy 2.3.5 / SciPy 1.17.0, bundled HiGHS 1.8.0 (`222cce7`), with the previously qualified `_core` SHA-256 `7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e`. The official Hessian and binding source identities are already recorded in [the v1 independent review](INDEPENDENT_REVIEW_V1.md). This review did not install or substitute another backend.

## Requirements for the actual runner

Requiring a Fraction type cannot prove where that Fraction came from. The runner must pass `assemble()['exact_qp_lower']`, not a Fraction conversion of the rounded solver vector. Its primal and gap calculations must use the reloaded stored-word difference `Fraction(new_word)-Fraction(parent_word)`. The candidate's immutable prefix, complete original batch forward, all protected labels, per-row CE and the fixed target must be checked after serialization. No new epsilon or alternative target may be introduced after a rejection.

Data identity, raw/anchored parent identity, original split ordering, protected-set construction, runtime resource limits and candidate acceptance are not established by these synthetic cases. In particular, exposed development labels used as constraints are not an independent validation set, and neither a classifier repair nor a small QP gap establishes NDU/trading gain or superiority to a new gradient baseline.

Exact source and receipt identities for this review are in [INDEPENDENT_REVIEW_V2.json](INDEPENDENT_REVIEW_V2.json).
