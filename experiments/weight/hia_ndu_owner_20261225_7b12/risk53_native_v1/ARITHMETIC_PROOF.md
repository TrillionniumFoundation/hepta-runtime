# Bounded native risk transform

This module implements the existing fixed-eta risk-control formulas. It does
not introduce a new optimum theorem or replace the Rust recursive NDU domain.
The executable profile fixes gamma = 1/4, alpha = 19/20, lambda = 5, decision
cost c = 1/100, and horizon 6. Inputs outside the declared domains are refused.
There is no clipping, epsilon, gradient step, or parameter fit in this module.

## Units and the cost convention

At a decision state, V includes that decision and every future decision,
including STOP or submission. Thus STOP is U0_base - c and a continuation is
-c + E[V_next]. Subtracting STOP cancels the current c exactly:

    q = (E[V_next] - U0_base) / A.

The first wire mode accepts E[V_next]. It does not accept Vtilde = V + c,
which would require another convention and a separate profile. The second
mode accepts the already normalized three student outputs and copies their
Q32 interval words unchanged. The global constant -gamma*eta belongs once in
the pooled objective; it is absent from conditional action differences.

The original action order is STOP, WAIT, READ, REPAIR, SUBMIT_0, SUBMIT_1.
The last two correspond to PUT and CALL in the algebra. Their normalized
scores are -d-kappa and +d-kappa, where d = 2p-1. The supplied posterior is
from the frozen learned law. Evaluating a policy under the independent law
does not change this policy-facing posterior.

## Exact extrema before rounding

Let x = f-eta. The hinge identities reduce the scale and penalty to

    A(x)   = 1 + (5/2) clamp(x+1, 0, 2),
    rho(x) = (5/2) max(1-|x|, 0),
    kappa(x) = rho(x)/A(x).

The clamp in this algebraic identity describes the piecewise hinge function;
it is not a clamp on an out-of-domain input. A increases with x. Both rho and
kappa rise on [-1,0], fall on [0,1], and vanish outside [-1,1]. Consequently
their interval minima occur at an endpoint and their maxima occur at an
endpoint or at zero. At zero, kappa = 5/7. This establishes A in [1,6], rho in
[0,5/2], and kappa in [0,5/7]. The kernel uses those exact extrema, including
the zero knot, before outward rounding.

U0_base = -f-5 max(f-eta,0) decreases with f and increases with eta. Its lower
endpoint is evaluated at (f_upper, eta_lower), and its upper endpoint at
(f_lower, eta_upper). For f in [0,2] and eta in [-1,3], U0_base is in [-17,0].

The absolute expected next value has an explicit input qualification domain
[-24,1]. For the frozen deadline-six task, the separate scientific source
proof uses f <= 2, terminal R in [-3,1], eta >= -1, and at most seven calls:
U_eta >= -23 and V >= -23.07. That proof is conditional on the fee-support
audit; the arithmetic kernel does not establish the fee audit itself.

For continuation intervals set z = E[V_next] - U0_base. The interval
arithmetic domain gives z in [-24,18]. A is positive. A positive lower
numerator uses the upper denominator for a lower quotient; a negative lower
numerator uses the lower denominator. The upper quotient uses the converse
choices. These operations enclose the real ratio even though the separate
U0 and A intervals discard correlation.

## Integer safety and directed rounding

Q is 2^32. The fee, eta and posterior interval endpoints are exact integers
in these units. An original binary64 or rational value is converted by
floor(value*Q) and ceil(value*Q), with no prior rounding to a nearest Q32 word.

The scale numerator is 2Q+5*clamp(x+Q,0,2Q), in [2Q,12Q]. The rho numerator
is 5*max(Q-|x|,0), in [0,5Q]. Division by two has explicit floor and ceiling
variants. Kappa is computed from these two undivided integer numerators, so
there is no intermediate loss from rounded A or rho.

Computing a Q32 ratio with num*Q could overflow u64. The internal native
helper starts with the ordinary quotient and remainder of |num|/den. It then
performs exactly 32 steps: double the remainder, subtract den if needed, and
append the resulting bit to the quotient. The invariant after k steps is

    |num|*2^k = quotient*den + remainder,  0 <= remainder < den.

No large product is evaluated. Here den <= 12Q, so the doubled remainder is
strictly below 24Q. The largest final quotient magnitude is at most 24Q in
the continuation domain, and all rho ratios are smaller. These quantities
fit u64 and signed i64. A nonzero final remainder decides whether the selected
outward direction needs one extra unit. A negative numerator reverses floor
and ceiling. The sign is restored only after the nonnegative arithmetic.

The student mode never feeds its possibly full-range signed i64 score words
into this helper or into subtraction. Its score endpoints are copied, then
compared directly. INT64_MIN and INT64_MAX therefore remain admissible in
this mode without an overflowing absolute-value computation.

For exact Q32 scalar inputs, A and rho widths are at most one unit, kappa
width is at most one unit, and U0 is exact. A conservative bound on a
continuation interval is 26 Q32 units: denominator width at most one, positive
denominator at least Q, numerator magnitude at most 24Q, and directed rounding
at the two ends. The boundary test actually reaches width 25.

If each exact original scalar is enclosed in an interval of width at most
one unit, x has width at most two units. Conservative resulting widths are:

| Output | Maximum width in Q32 units |
| --- | ---: |
| A | 6 |
| rho | 6 |
| kappa | 7 |
| U0_base | 11 |
| STOP absolute | 12 |
| d | 2 |
| PUT or CALL | 9 |
| each continuation | 158 |
| remaining horizon | 1 |

For kappa the largest absolute derivative is 5/2; for continuation, the
separate numerator width is at most 12 and the denominator width at most 6,
giving a conservative 12 + 24*6 + 2 = 158 units. These are numerical bounds,
not sampling confidence intervals. Wider supplied intervals are allowed
inside the same domain and are not assigned these narrow-input bounds.

## Action certificate and refusal semantics

The candidate action is the first legal action with the largest lower score
endpoint. To certify candidate k, its lower endpoint must be strictly larger
than every earlier legal action's upper endpoint, and at least every later
legal action's upper endpoint. Thus every real score selection inside the
boxes has the original first-index argmax k. If the condition fails, the
result is UINT64_MAX, meaning unresolved. No midpoint or epsilon chooses an
action. This certificate is sufficient and can conservatively abstain.

All rows, digest shapes, extents, domains, ordering, and duplicate row
bindings are checked before any output store. A rejected call leaves the
entire output sentinel unchanged. The actual ABI wrapper uses separately
owned, nonoverlapping buffers, a read-only input mapping, and output canaries.
This arithmetic argument does not establish alias safety for arbitrary raw
foreign callers; the admitted runtime and owner retain that responsibility.

Nonzero digests are framing and correlation checks, not proof of authority.
The evidence adapter must independently bind the original owner, model,
frozen scientific objective, learned law, evaluator, fee-state support and
native codelease. No native arithmetic result authorizes model promotion.
