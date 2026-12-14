# Exact bounded Bellman-row enclosure

This proves properties of the declared integer algorithm and host encoding.
It does not prove the compiler backend, foreign-memory model, provenance, or
actual-environment containment. Native execution is separate implementation
evidence. This component evaluates one row, not a global NDU objective.

## Source row and admitted domain

For n outcomes, let

\[
\mathcal P=\{p:\ell_i\le p_i\le u_i,\ \sum_i p_i=1\},\quad
Q^-=r^-+\min_{p\in\mathcal P}\sum_i p_i(L_i-f_i^+),\quad
Q^+=r^++\max_{p\in\mathcal P}\sum_i p_i(U_i-f_i^-).
\]

Probability bounds are in [0,1] and must have lower sum <=1<= upper sum.
We admit n<=16, reward/child-value endpoints in [-16,16], branch fees in
[0,16], baseline upper in [-48,32], and margin in [0,16]. Out-of-domain
values are rejected, not clipped. A zero-outcome terminal row returns only
its immediate reward interval. Actual old1004 fees have equal source lower
and upper endpoints; the contract also permits bounded fee intervals.

## Outer set and integer optimum

With P=2^30 and D=2^24, exact host Fraction arithmetic forms

\[
a_i=\lfloor P\ell_i\rfloor,\quad b_i=\lceil Pu_i\rceil,\qquad
\mathcal P\subseteq\widehat{\mathcal P}
=\{p:a_i/P\le p_i\le b_i/P,\ \sum_i p_i=1\}.
\]

Original probability points are never rounded and renormalized. Non-dyadic
points remain inside the continuous outer set. Reward/value lower endpoints
are rounded down to 1/D, upper endpoints up. Fee lower endpoints round down,
upper endpoints up. Hence lower child-minus-fee coefficients decrease and
upper coefficients increase.

For scaled masses, initialize lower allocations a_i, remaining mass
R=P-sum(a_i), and capacity c_i=b_i-a_i. Order coefficients increasingly for
minimum, decreasingly for maximum, with index tie breaking. If C_i is total
capacity preceding i in this order, the HIA extra allocation is

\[
x_i=\min(c_i,\max(0,R-C_i)).
\]

The telescoping sum is min(R,sum(c_i))=R by feasibility. Allocations are
integral, within bounds, and sum to P. Transferring mass from a worse
coefficient to an unsaturated better coefficient improves the objective,
so this water filling is optimal over the continuous outer simplex. Its
integer bounds and total admit an integral optimum: all but at most one
vertex coordinate are at integer bounds, and the residual is integer.
This is why integer optimization here is safe; minimizing over an arbitrary
discrete subset would not provide a safe lower bound.

HIA computes predecessor capacities by bounded comparisons and loops, not a
host sorting callback. The Fraction reference sorts and fills sequentially.
Their opposite index tie orders change allocations but not objective values.

## Signed values and directed division

Let B=16D. A directed-rounded reward or child value v is encoded as vD+B,
in [0,2B]; fees use unsigned units in [0,B]. For the lower coefficient,

\[
z_i^-=(L_i^{enc}+B)-f_i^{+,units}
=D\widehat{(L_i-f_i^+)}+2B\in[0,3B].
\]

The upper coefficient uses child upper minus fee lower. Fees are subtracted
**before sorting**. Sorting child values alone would be incorrect when fees
differ across branches.

For exact integer objective numerators S^-,S^+, native outputs are

\[
q^-_{enc}=r^-_{enc}+\lfloor S^-/P\rfloor,\qquad
q^+_{enc}=r^+_{enc}+\lceil S^+/P\rceil.
\]

Interpret them as (q_enc-3B)/D. Dividing a nonnegative numerator and then
removing an integer offset gives true floor/ceiling even for negative decoded
results; it is not truncation toward zero. Native ceiling is (S+P-1)//P.
Terminal n=0 returns r_enc+2B and zero numerator fields. Thus

\[
\widehat Q^-\le Q^-\le Q^+\le\widehat Q^+.
\]

General output range is [-48,32], encoded as [0,5B]. **Child input range is
only [-16,16].** Arbitrary outputs cannot simply be chained into a whole DAG.
The host must establish each child's bounds are in the admitted domain;
otherwise the encoding or native validator refuses the row.

## Finite arithmetic and rejection

All fields are validated before objective calculations or output writes.
Input is bounded at 832 bytes. Count n is bounded before computing offsets.
Probability words are <=P, reward/value words <=2B, fees <=B; intervals and
the nonterminal simplex are checked explicitly.

- All capacity/probability sums are <=16P=2^34.
- Child encoding plus B minus fee is nonnegative and <=3B.
- A branch mass is <=P, so one product is <=3BP=3*2^58.
- The proven total mass P bounds the objective by 3BP<2^60.
- Even sixteen independent maximal products sum to 3*2^62<2^64. This
  defensive bound excludes overflow before the assigned-total check too.
  Adding P-1 for ceiling still fits u64.
- Output, baseline-plus-margin and advantage-offset arithmetic is <=10B.

Unsupported counts and u64::MAX fields are rejected before unsafe offset or
product calculations. These finite-domain bounds justify the HIA wrap
opcodes; u64 is not treated as an unbounded integer. Internal mass or bound
inconsistency returns an error before writes.

The foreign call requires valid, disjoint live buffers and stable read-only
input. Concurrent mutation or invalid pointers are outside the contract.
Every normal validation refusal preserves all input and output bytes. This
is neither a crash-atomic nor a durable-store transaction guarantee.

## Local gate and host proof responsibilities

The host supplies a justified baseline upper U_B and margin mu>=0. Both
round upward. Native accepts a changed action only when

\[
\widehat Q^-\ge\lceil DU_B\rceil/D+\lceil D\mu\rceil/D.
\]

This implies Q^- - U_B >= mu. Quantization can reject an original Fraction
success, but cannot accept an original Fraction failure. Unchanged proposals
return no accepted change. The exact grid advantage is also returned, with
a 5B offset.

The kernel does not authenticate action identity, validate a DAG, establish
child/baseline bounds, or prove actual-law containment. The old1004 host
validates graph identities and existing baseline Bellman recurrences; its
baseline envelope remains host-provided Fraction evidence. Applying a whole
policy-improvement theorem further requires lawful policies, baseline and
graph conditions, and the simultaneous-change argument. A row's accepted
bit alone does not supply them.

Nonrectangular correlations are harmless to a conservative enclosure when
the source set is contained in the supplied rectangular outer domain. This
component does not prove that containment, cross-row consistency, or solve
a globally coupled uncertainty problem.

## Explicit single-row quantization loss

For n>0, each endpoint widening relative to the source Fraction row is at most

\[
\epsilon_n=4/D+48n/P.
\]

For any outer feasible probability q, clamp coordinates into the original
box. Each moves by at most 1/P. If upward/downward corrections total a,b,
repair the remaining sum error inside the original box. Source feasibility
provides sufficient capacity. Total L1 movement is at most
`a+b+|a-b|=2max(a,b)<=2n/P`. Thus an original feasible p is this close to q.
Both vectors sum to one, so their objective difference is at most half the
coefficient span times their L1 distance. Child-minus-fee values lie in
[-32,16], giving span<=48 and probability contribution <=48n/P.

Child/fee rounding adds <=2/D, reward rounding <=1/D, and final directed
rounding <=1/D. The same reasoning applies to both endpoints. At n=16 the
bound is exactly 2^-20. A terminal endpoint widens by strictly less than 1/D.

Baseline-upper rounding adds <1/D to lost advantage; margin rounding adds
<1/D to the threshold. Total extra conservatism of the decision is bounded
by epsilon_n+2/D. These bounds are local to a row and its supplied baseline
envelope. They are not recursive deep-DAG bounds or estimates of unknown-law
or model error.
