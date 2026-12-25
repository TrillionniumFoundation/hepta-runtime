# Scalar recursive utility: arithmetic profile

The native entry implements the finite scalar zero-noise recurrence already
defined by `hepta-ndu/src/recursive.rs`:

\[
U_n=T,\qquad U_i=\operatorname{clip}_{[L,H]}
\left(I_i+\operatorname{RNE}(d_iU_{i+1}/2^{32})\right).
\]

The admitted profile has 1–512 events, signed i64 terminal/instant/bound/value
words, `L < H`, terminal and instants inside the bounds, and integer discount
words between zero and `2^32`. RNE is signed symmetric nearest, ties-to-even.
The native entry adds a fixed profile identity and owner binding digest to the
upstream path fields. Every event is validated before the first output write.

## Multiplication

Write `Q=2^32`, `m=abs(U)=h*Q+l`, with `0 <= l < Q`. Compute the magnitude in
u64 using wrapping subtraction, so `abs(i64::MIN)=2^63` remains representable.
For the admitted discount `0 <= d <= Q`, compute

\[
a=dh,\quad b=dl,\quad q=a+\lfloor b/Q\rfloor,\quad r=b\bmod Q.
\]

This is exactly the quotient/remainder of `d*m` divided by Q. Both products
fit u64: `h <= 2^31` gives `a <= 2^63`; `l <= Q-1` gives
`b <= Q(Q-1)=2^64-2^32`. Their sum is
`q=floor(d*m/Q) <= m <= 2^63`, also representable. Increment q precisely when
`r > Q/2` or `r == Q/2` and q is odd. Because the exact value is at most the
integer m, its nearest integer is also at most m. Restore the sign using
two's-complement wrapping subtraction and a bit-preserving i64 cast. A positive
input has magnitude at most `i64::MAX`; a negative input may attain `2^63` and
therefore `i64::MIN`. Negative values rounding to zero produce zero.

This internal multiplier does not replace the upstream general
`mul_q32_ties_even(left_i64,right_i64)` API. The upstream API permits other
operand signs/ranges and can return an arithmetic error on its result range.

## Addition and clipping

Let c be the rounded continuation. When `c >= 0`, only H can be exceeded because
`I >= L`. If c is positive, `c <= U_next <= H`, so `H-c` is representable; for
c zero it is trivially representable, including all-negative bounds. If
`I > H-c`, emit H and increment the projection count. Otherwise the checked
sum is inside `[L,H]`.

When `c < 0`, discounting the negative next value yields
`L <= U_next <= c < 0`, so `L-c` is representable. If `I < L-c`, emit L and
increment the count; otherwise the checked sum is in bounds. Equality at the
bound is not a projection. This equals upstream i128 addition followed by
clipping, without first attempting an overflowing i64 addition.

Induction from the validated terminal preserves the in-bounds premise at every
backward step. The argument proves the algorithm's arithmetic under its input
profile. It is not a formal proof of the entire compiler or native backend.
Input/output buffer separation is supplied by the existing owned-buffer runtime
capability; this arithmetic argument does not independently prove alias safety.
An independent peer reviewed the split multiplication, MIN handling, rounding
and clipping conditions without finding an arithmetic blocker.

## Evidence and rejected inputs

The owner reproduces the upstream SHA-256 stream: original ASCII domain; five
context digests; terminal/lower/upper signed big-endian i64; event count u64;
each sequence, event digest, preference digest, instant and discount; all output
values; then u32 projection count. The native kernel performs the arithmetic;
the owner computes this digest from retained complete native I/O. Receipts state
this division explicitly. Digests alone authenticate neither legal actions nor
an independent external outcome observer.

Malformed header, extent, bounds, missing identity, sequence, duplicate event,
discount or instant is rejected before an output store. Error codes are this
wire's codes, not Rust enum discriminants. The duplicate-event scan is bounded
quadratic (at most 130,816 prior-event comparisons), replacing Rust's BTreeSet.

## Scope compared with the existing project

| Item | This implementation |
|---|---|
| Scalar recurrence | Same signed Q32 recurrence on admitted discount domain; extra profile and owner identities |
| General Q32 multiply | Internal discount multiplier only; not the whole Rust multiplication API |
| NDU-GV-001 | Exact utility U `[5755256177,4509715661,4294967296]`; no forward preference P solver |
| Native backend | Pinned Hepta HIA compiler and code lease; no Rust binary cross-execution |
| Hashing | Original Rust framing computed by the owner over complete native outputs |
| General stochastic FBSDE | No Z/noise, conditional-expectation regression or general coupled solver |
| Production preferences/units | Explicit frozen benchmark research profile only |
| Model quality | Existing risk-budget numerical decision unchanged; recursive values are advisory |

## Gross terminal and fee control

Benchmark terminal atoms are gross `+1/-1/0`; each transition contributes its
negative fee exactly once. The terminal action is an event with zero instant
and unit discount. The separate research continuation discount is `3435973837`,
the existing NDU-GV-001 constant.

The all-unit-discount control reconstructs the original net payoff PMF exactly
before Q32 conversion. For k transition fees, nearest-even conversion changes
each path by at most `k/(2Q)`. Terminal atoms are exact; unit multiplication
adds no rounding. With no projection, the mean obeys the probability-weighted
bound. All eight frozen paths have six transitions. Observed absolute mean
error is `20132659/72057594037927936`, below `3/4294967296`. This control rejects
using an already net-of-fees terminal payoff and charging fees again.
