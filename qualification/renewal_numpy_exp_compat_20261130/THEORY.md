# A bounded reproduction of one pinned binary64 exp path

## Claim and premises

This component reproduces the *arithmetic words* of the regular
`__svml_exp8_ha` lane in the NumPy 2.3.5 source dependency identified in
UPSTREAM.md, for every finite binary64 input in the closed interval
`[-700,700]`, under round-to-nearest/ties-even, gradual underflow and masked
floating-point exceptions. It is not an approximation theorem for the exact
real exponential. It does not prove that an arbitrary NumPy installation
actually selected this function.

The bound is the original Renewal sigmoid's existing clip interval. The
library refuses a word outside that interval; it does not change the clip
rule, broaden source admission, or reinterpret any old experiment. Infinity
and every NaN representation are refused. Both input zero words are retained.

NumPy's pinned `DOUBLE_exp` selects the SVML vector loop only with the
appropriate compiled AVX512_SKX/SVML dispatch, nonoverlapping arrays and
loadable/storable strides. That loop zero-pads the final incomplete vector
and calls the same eight-lane function, then stores only active lanes. The
bounded function has no exceptional lane, so its word calculation is
independent of neighbouring lanes. A real source-profile qualification must
separately bind the extension, dispatch, original shape/strides and caller
arithmetic. Exported symbol presence alone is insufficient.

## Exact initial directed reduction

Write all quoted constants as the exact real values of their stored binary64
words. Let

- `L = bits(0x3ff71547652b82fe)`, the stored log2(e) constant;
- `C = bits(0x42f8000000003ff0) = 3*2^47 + 1023`.

The source first computes `y = RZ(C + x*L)` using a fused operation with
embedded toward-zero rounding. It then computes `N = RN(y-C)`.

For the complete bounded input domain, `C+x*L` is positive and remains in
the same `[2^48,2^49)` binade. Its binary64 spacing is exactly `1/16`, and
`16*C` is an integer. Thus directed rounding is downward rounding and

`y = C + floor_exact(16*x*L)/16`.

The subtraction is exact, either directly from these represented grid values
or by Sterbenz's lemma. Therefore

`N = q/16`, where `q = floor_exact(16*x*L)`.

This identity is not obtained by rounding the product `x*L` first. That
shortcut could change the range-reduction index near a cell boundary.

For a normal input write `x = sign*m*2^e`, with a 53-bit integer significand.
For a subnormal use its stored fraction and `e=-1074`. Since
`L = 0x171547652b82fe * 2^-52`, the exact magnitude of `16*x*L` is
`(m*0x171547652b82fe)*2^(e-48)`. The integer product has at most106bits.
All permitted inputs have `48-e>0`. The Rust implementation performs the
exact right shift and retains whether any discarded bit was nonzero.
Positive inputs use the quotient. Negative inputs use its negation and
subtract one exactly when the remainder is nonzero.

The shift can exceed127. Such a shift is handled before the shift operator:
the positive quotient is zero, while a negative nonzero input has floor−1.
In particular, the least negative subnormal has `q=-1`, not zero. Both
positive and negative zero have `q=0`, and `N` is positive zero, just as
the original fused operation followed by subtraction. DAZ would invalidate
this subnormal argument, so that numerical mode is refused before arithmetic.

The low four bits of `C`'s stored word are zero. Consequently the source's
16-entry permutation index is `q mod16` with Euclidean remainder. The
source's power-of-two scale is `floor(N)`, therefore `q div16` with
Euclidean division. Rust's truncating negative integer division would be
incorrect here; the implementation explicitly uses `div_euclid`.

## Remaining arithmetic

Using the original exact constants and table words, the operations are:

1. `r1 = RN_fma(-N,LN2_HIGH,x)`;
2. `r = RN_fma(-N,LN2_LOW,r1)`, followed by the original bit mask;
3. `r2 = RN(r*r)`;
4. `p56 = RN_fma(C6,r,C5)`, `p34 = RN_fma(C4,r,C3)`,
   `p12 = RN_fma(C2,r,C1)`;
5. `p36 = RN_fma(p56,r2,p34)`;
6. `p16 = RN_fma(p36,r2,p12)`;
7. `p = RN_fma(p16,r,TABLE_TAIL[index])`;
8. `s = RN_fma(p,TABLE_HIGH[index],TABLE_HIGH[index])`;
9. exact scaling of `s` by `2^floor(N)`.

There are nine RN fused multiply-adds, one ordinary multiplication for `r2`,
and no call to libc exp. The multiplication used to represent `q/16` is
exact. Each fused operation is written as one Rust `mul_add`; the other
multiplications must not be contracted with an addition. No fast-math option
is permitted in the qualifying build.

The source's rare-lane threshold exceeds700. An exact rational proof from
the frozen constants also shows `abs(r)<1/20` and `1/2<s<4` throughout the
whole domain. Let `u=2^-53`, `eta=2^-1074` and
`rho(M)=u*M+eta/2`. If `d=N-xL`, then `-1/16<d<=0`. The first exact
remainder is bounded by

`M1 = 700*abs(1-L*LN2_HIGH) + LN2_HIGH/16`.

Its rounding error is at most `e1=rho(M1)`. Since `abs(N)<1016`, the
second rounding error is at most
`e2=rho(M1+e1+1016*abs(LN2_LOW))`. The final remainder bound is

`700*abs(1-L*(LN2_HIGH+LN2_LOW)) + (LN2_HIGH+LN2_LOW)/16 + e1 + e2`.

This is strictly below1/20; hence the original mask does not change the
remainder. Exact interval propagation through the nine fused operations,
with a rho bound at every rounding, gives the bounds for `s`. The proof
generator stores the complete rational bounds in RANGE_PROOF.json. It
does not use exp evaluations, NumPy, sampled model inputs or a solver.

The integer bound `1<L<29/20` gives conservative scale limits
`[-1016,1015]`. Together with `1/2<s<4`, every scaled result remains normal
and finite. The source's rounded scale is therefore exact: changing the
binary64 exponent and retaining the significand gives the identical word.
The implementation checks all these invariants and returns an error if a
future constant or source change violates them. Such an error is never an
exp value or a compatibility certificate.

## Profile and output limits

The x86_64/little-endian entry observes MXCSR before and after the operation.
It requires RN/ties-even, FTZ=false, DAZ=false and all six exceptions masked.
Sticky exception flags may differ: the source uses SAE instructions and the
Rust implementation does not promise equivalent flags or errno. No control
register is changed by the production primitive. The six rejected-profile
manufactured cases use a test-only scoped restoration guard.

A frame has at most4096 input words. Every representation is validated before
the first fused operation. The response includes input/output words and the
exact integer reduction as raw little-endian bytes, plus MXCSR before/after.
It is bounded by98324bytes and does not put large integers through JSON.
Missing/trailing bytes, invalid counts and any inadmissible word refuse the
whole frame. A failed process is not certified; its external owner must
retain stdout/stderr and actual cost, and must not interpret an absent
response as zero numerical work.

## Qualification boundaries

The public oracle emulates the original large positive RZ fused operation,
subtraction, word index, each RN fused operation and final scaling with exact
integer/rational rounding. It does not reuse the native integer-floor
implementation. Inputs cover both signed zeros, all powers of two from the
least subnormal through the bounded normal range, integers across the clip
domain, neighbours of fixed reduction thresholds, and a fixed public
pseudorandom word set. All corpus words are public, finite and predeclared.
Four native controls exercise the exact reduction, output words, rejection
profile and bounded frame contract. They are evidence for this component,
not exhaustive execution over every input word.

Existing original five-parent strict parity remains0/5. The original
437-row sigmoid cause experiment remains a separately frozen identity.
Kaggle seen437 is a different, still UNKNOWN request and is never replayed
or cleared by this work. No hidden/head/graph/DP/model call, original-array
read, quality approval, optimizer, owner grant, registered Runtime change
or production deployment is part of this kernel qualification.

