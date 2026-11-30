# Pinned clipped-exp compatibility, new independent version

This qualification follows the retained all-GEN tanh-only result: every X85,
z48, H49 and full four-logit word matched, while 1,355 states differed in the
two complementary Belief scores. It preserves that strict failure and does not
change the original PR215, PR218, PR220 or old numerical gates.

The new std-only Rust library implements the specific NumPy 2.3.5 / SVML fast
path on finite exp arguments `[-700,700]`. The public `evaluate_logit` adapter
accepts a finite logit, applies the original `-clamp(logit,-700,700)`, and returns
exp, belief, both scores, and the exact reduction index. It does not read or
modify weights. It has no gradients, optimizer, graph or Bellman implementation.

## Exact source and first directed rounding

NumPy v2.3.5 dispatches supported, disjoint AVX512_SKX F64 exp arrays to
`__svml_exp8_ha`. Its SVML gitlink is
`3a713b13018325451c1b939d3914ceff5ec68e19`. The vendored
`linux/avx512/svml_z0_exp_d_ha.s` has SHA-256
`fd6538e25d5f689e34e35b136d3bda0d09b78142e468e15e6b895a889f5b0b60`.
Source URL:
<https://github.com/numpy/SVML/blob/3a713b13018325451c1b939d3914ceff5ec68e19/linux/avx512/svml_z0_exp_d_ha.s>.
NumPy dispatch source:
<https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/loops_exponent_log.dispatch.c.src>.
Upstream source headers and license are retained. Table extraction is recorded
separately; all scalar vector constants are checked to have eight identical lanes.

Let the source constants be the exact binary64 words
`L=0x3ff71547652b82fe` and `A=0x42f8000000003ff0`.
Thus `A=1.5*2^48+1023`, not just the approximate constant in the assembly comment.
The first instruction is `FMA_RZ(x,L,A)`, with directed round-toward-zero; all
following FMA instructions use round-to-nearest. For `|x|<=700`, the exact sum
`A+xL` remains positive in `[2^48,2^49)`, whose F64 lattice spacing is `1/16`.
Because `16A` is integral,

```
FMA_RZ(x,L,A) = A + floor(16*x*L)/16.
N = RN(FMA_RZ(x,L,A)-A) = floor(16*x*L)/16 exactly.
```

Write an exact finite input as `x=sign*m_x*2^e_x`, including the hidden bit in
normal `m_x`; subnormals use `e_x=-1074`. With the exact 53-bit significand `m_L`,

```
16*x*L = sign * (m_x*m_L) * 2^(e_x-48).
```

The product has at most 106 bits and fits u128. The right shift is at least 91
in the clipped range. For shifts >=128 a nonzero magnitude is below one, so its
floor is 0 if positive and -1 if negative. Otherwise integer quotient/remainder
give exact floor, using negative ceiling for negative input. Signed zero gives
q=0. This reproduces the directed rounding without changing process rounding
mode or approximating it by RN `mul_add`.

The reduction result is `N=q/16`, exactly representable. The source table index
is `q rem_euclid 16`, because A's low four representation bits are zero. Its
scaling exponent is `q div_euclid 16`; truncation for negatives would be wrong.

## Remaining operation order

Using the exact Th/Tlr table words and coefficient words, the new code preserves:

```
r = RN_FMA(-N, ln2_hi, x)
r = RN_FMA(-N, ln2_lo, r)
r = from_bits(bits(r) & 0xbfffffffffffffff)
r2 = RN(r*r)
p56 = RN_FMA(c6,r,c5)
p34 = RN_FMA(c4,r,c3)
p12 = RN_FMA(c2,r,c1)
p36 = RN_FMA(p56,r2,p34)
p16 = RN_FMA(p36,r2,p12)
p   = RN_FMA(r,p16,Tlr[j])
t   = RN_FMA(p,Th[j],Th[j])
out = RN(t * 2^floor(N))
```

The source callout threshold is about 707.7032713517042, outside this domain.
Here q is in [-16159,16158], the scale exponent is in [-1010,1009], and powers
of two are normal F64 values. The reduction remainder is below 0.05 in magnitude;
the stated coefficient words and Th/Tlr ranges bound t within [0.94,2.02]. Thus
scaling neither overflows nor reaches subnormal output in this domain. The Rust
code also rejects any nonpositive or nonnormal result instead of silently
expanding the qualified domain.

This is equivalence to a particular rounded operation sequence, not a correctly
rounded mathematical exp proof. It requires RN and gradual underflow. The CLI
checks those controls before and after. It does not reproduce suppressed status
flags or errno, and is not a general all-finite exp implementation.

## Qualification and intended actual experiment

Rust 1.95 build, formatting, Clippy and three boundary tests run in an isolated
workflow. Those tests do not constitute model quality evidence. Public exact
dyadic grid controls and same-vector NumPy comparisons must be frozen before
execution. Only after they pass may a separate fixed comparison read the already
sealed actual 72,374 Belief logits. It must compare all exp intermediates and
the final score words, preserve original graph row order, and report every row.
No new X, hidden, head, graph, DP, optimization or parameter work is needed.

The existing tanh-only result remains an immutable failed gate. No production
kernel or live checkpoint is modified by this package. Integration and broader
domain qualification require their own source-bound receipts.
