# Numerical clearance for the internally generated strict Q147 problem

The strict operation now separates its semantic halfspaces **P** from the
numerical proposal problem **P+**. The existing caller-facing conditional
planner keeps its original request and single-problem behavior.

For every original, already upward-rounded semantic RHS `b`, P+ stores the
least finite F64 value at least `b + 2^-30`. All coefficient words, row order,
memberships, source49 score error, first-index tie margin, BFS target and
original Q147 radius remain unchanged. The bounded QR algorithm and its
existing `FEASIBILITY_TOL = 1e-10` are also unchanged.

The QR input is P+. The one-add ISA proposal is materialized privately, its
actual stored difference from the original anchor is checked against the
original norm budget, and **every exact stored halfspace is checked against P**.
Exact zero-margin feasibility of P+ is neither required nor claimed. Only then
can the original complete-state transaction run. That transaction still
requires every state value to be nondecreasing and the root gain to be strictly
positive under the bound stored-dyadic additive graph objective.

## Why there are two problems

The two registered development graphs produced finite nonzero QR proposals
inside the original ball. Their stored semantic minima were approximately
`-3.04e-17` and `-7.16e-17`; both proposals were correctly abandoned before any
candidate forward or value gate. The solver's real-valued points already had
small negative slacks. Parameter storage rounding improved one graph and
worsened the other. Removing upward RHS rounding would not repair those rows.
These results are preserved as two abstentions, not reported as accepted edits.

Under the strict compiler's admitted domain, an original Q147 norm below two
and a successful original stored-radius check imply the candidate norm is
below three. Finite RNE64 inverse-add error is less than `4u` per word, with
`u=2^-53` and absolute underflow unit `eta=2^-1075`. Thus the numerical proposal
norm is below two. Each generated row has at most 98 nonzero coefficients of
magnitude at most one, so its absolute dot-product sum is below 20.

For the original sequential 147 multiply/add scan, the dot, residual
subtraction and parameter-write effects sum to less than `2^-40`. The existing
F64 feasibility tolerance is below `2^-33`. A normal finite solver return and
successful original stored-radius check therefore imply every original P
slack is strictly greater than

`2^-30 - 2^-33 - 2^-40 = 895 * 2^-40`.

This is a conditional source-profile bound. The implementation still performs
the complete exact P check and the complete candidate value gate. It does not
infer feasibility of every goal or authorize an alternative target retry.

## Identity and owner checks

The strict-only numerical token cannot be deserialized from a request. The
semantic summary retains P as `problem_sha256`; named source commitments add
the complete P+ wire and clearance certificate. The existing summary,
composition, program and actual-candidate identity chain therefore binds both
problem roles. The strict output schema and binding domain are version 2.

The report includes complete P and P+ bytes across its semantic summary and
numerical certificate. P is stored only once in available reports; an
unavailable numerical certificate retains P itself. No rows are omitted.

The owner independently checks every coefficient word, row extent, RHS and
source join. It verifies directed minimality by comparing the exact target
`b+2^-30` with both the reported P+ RHS and that word's numerical predecessor.
It does not call the native strengthening constructor, recompute the neural
outputs, or evaluate graph DP. Its worker trust and authenticated durable
execution boundary remain the existing ones.

An out-of-domain P+ RHS produces explicit numerical unavailability with all
offending row indices. The original domain is not widened or clipped, and the
result is not a global weight-family impossibility certificate. A proposal
failure retains the parent; a failed full transaction restores the complete
parent bytes; an uncertain transport remains unknown.

## Scope

This is a bounded native planner-to-transaction integration for the fixed
original-trunk/B49 Q147 profile and supplied six-tick graph. It does not certify
the feature producer's physical law, financial Call/Put semantics, a general
NDU objective, opaque backend portability, fresh-sample improvement, or
production activation. The new code is subject to separately recorded source,
build, manufactured-control and actual-development qualification.
