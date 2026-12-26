# Finite binary64 linear arithmetic contract — draft v1

## Scope

The proposed HIA v8 program computes binary64 addition, multiplication and finite comparison using integer operations. It is separate from the qualified P641 weight-word transaction. No hardware F64 opcode, native Actor, transcendental function, model gain, optimizer, checkpoint edit, production adoption or FMA equivalence is claimed.

The generator and Python models are unexecuted source drafts. Local storage went offline. Generated HIA, schema closure, exact resource limits and independent review must be sealed before native execution. This document does not authorize a run.

## ABI and domain

Exports: f64_add_rne, f64_mul_rne, f64_compare_rne. Each takes (readbuf, mutbuf), returns u32, requires input 16 bytes and output 8 bytes. Input holds two little-endian u64 words. Successful add/mul output is a binary64 word. Comparison output is integer 0 (less), 1 (equal), 2 (greater), in 8 little-endian bytes.

Status 0: success. Status 1: either exponent field is 2047, including every NaN and infinity. Status 2: result rounds to infinity. Status 3: invalid buffer extent. Status 4: internal invariant failure. Every error preserves the complete initial output. Separate non-aliasing input/output buffers are required by the admitted host ABI; numerical code alone does not establish ownership.

All finite inputs, including signed zero and subnormal values, are in the intended domain. Rounding is nearest, ties even. Underflow is gradual with one final rounding; overflow is an explicit rejection. There are no exception flags, saturation or NaN payload propagation.

Exact opposite-sign addition cancellation gives +0. -0 + -0 gives -0. Multiplication and rounded-underflow zero use the input sign XOR. Comparison identifies signed zeros as equal.

## Addition and common rounding

Decode sign, effective exponent max(rawExponent,1), and significand with a hidden bit only for normal values. Sort magnitude words. Shift significands left three bits, right-shift-jam the smaller operand, then add/subtract by signs. The sum fits in 57 bits.

Carry shifts right with jam once. Cancellation shifts left while significand < 2^55 and exponent > 1. For exponent < 1, shift-jam by 1-exponent and set exponent to 1. Round once using the low three bits: increment if remainder > 4, or remainder == 4 and retained significand is odd. Handle rounded significand carry before overflow. At exponent 1, a significand below 2^52 encodes subnormal; rounding to 2^52 gives the minimum normal.

Deep cancellation normalization occurs only when alignment is exact. For exponent difference <= 3, significand<<3 loses no nonzero bits. For larger differences, subtraction needs at most one left shift. A jammed subtraction is odd before that possible shift; afterwards its low residue cannot turn a non-tie into a halfway tie.

Right-shift-jam has separate branches for 0, 1..63, and >=64, so no 64-bit shift by >=64 is evaluated.

## 53 x 53 product using 32-bit limbs

Normalize a nonzero subnormal left, reducing its exponent per step. Let a=a1*2^32+a0, b=b1*2^32+b0. Low limbs are <2^32, high limbs <2^21.

p0=a0*b0; p1=a0*b1; p2=a1*b0; p3=a1*b1
mid=(p0>>32)+(p1&mask32)+(p2&mask32)
lo=(p0&mask32)|((mid&mask32)<<32)
hi=p3+(p1>>32)+(p2>>32)+(mid>>32)

All four partial products fit u64. The exact product is hi*2^64+lo; 2^40<=hi<2^42 and mid<3*2^32. No whole 53 x 53 checked u64 multiply is attempted.

Let top be 1 iff product bit 105 is set (not the number 105). Right-jam by 49+top: combine (hi<<(64-distance))|(lo>>distance), then OR whether discarded lo bits are nonzero. The result leads at bit 55. Exponent ea+eb-1023+top lies in [-1125,3070]. Each subnormal needs at most 52 left-normalization steps. The same final rounder handles subnormals and overflow without intermediate floating-point rounding.

## Fixed qualification inputs and independence

MANUAL_CASES.json fixes 89 numerical cases plus 6 malformed-buffer cases. These cover signed zeros; cancellation; exponent gaps; even/odd ties and adjacent values; carries; normal/subnormal boundaries; 52-step normalization; deep underflow; both product top-bit branches; cross-limb carries; normal and subnormal product ties; overflow thresholds; NaN/Inf refusal; and malformed extents.

rational_oracle.py imports Fraction, not integer_model.py. It computes exact rational sums/products/order and rounds by integer quotient and ties-even. It does not use GRS, NumPy, BLAS, HIA or hardware float arithmetic. integer_model.py is an algorithm model, not native evidence.

Actual qualification must compare Core and native statuses and full output bytes separately to the independent oracle, verify unchanged input, and preserve all failures. An A5 preimage is used for ordinary outputs; extent errors preserve their entire short/long output. Comparing Core with native, or an image with itself, is insufficient.

A one-candidate admission with baseline and candidate sides has a proposed maximum of 190 Core + 190 native top-level calls, zero warmups and zero owned calls. These are arithmetic functional cases, with no candidate selection or model evaluation. Exact API and resource protocol remains to be frozen.

## Remaining Actor work

tanh, sigmoid/exp, normalization, Bayesian state propagation, framework reduction order, BLAS/FMA dispatch and full original-Actor behavior are not qualified. Later reductions must declare exact add/mul ordering and compare to the intended Actor at action boundaries. Native arithmetic, P641 word editing, host checkpoint materialization and exact prior-quality binding must remain distinct capability registrations.
