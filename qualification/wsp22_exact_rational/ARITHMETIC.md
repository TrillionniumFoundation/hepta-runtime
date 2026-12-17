# Exact rational ordering in native HIA: bounded kernel and actual qualification

## Domain and interface

The generated Core-v8 module represents each unsigned integer as little-endian base B=2^31 limbs, stored in four bytes per limb. Its internal rational_compare_buffer accepts 1..128 limbs for each of |a|, d, |b|, e, plus two signs. Thus each integer is at most 3968 bits and a cross product uses all 256 limbs, at most 7936 bits. The input buffer must contain at least 32*n bytes, including scratch products.

The public rational_compare_961 entry uses 126 u64 arguments: two signs and 124 limbs. Its 31-limb integer domain is 961 bits. The public scalar ABI does not expose arbitrary borrowed storage. The four 3968-bit constructed entries instantiate immutable data and call the same internal kernel; this does not expand the public scalar ABI.

The kernel returns -1, 0, or 1 for exact ordering, 2 for invalid input, and the allocating scalar/fixture entries return 3 on allocation refusal. Every limb, sign, denominator, and zero-sign condition is checked before opposite-sign shortcuts. Both denominators must be positive. Zero numerators require sign zero; a zero numerator need not have denominator one. The Python encoder rejects oversized integers rather than truncating them.

## Arithmetic argument

For positive denominators,
    sign(a/d - b/e) = sign(a*e - b*d).
Opposite signs are handled only after full validation. Equal negative signs reverse the unsigned cross-product comparison.

In schoolbook multiplication each stored output digit is normalized immediately. At a single cell,
    t = output_digit + left_digit*right_digit + carry.
Inductively, each digit and carry lies in [0,B-1], hence
    0 <= t <= (B-1) + (B-1)^2 + (B-1) = B^2-1 < 2^62.
The quotient and remainder by B remain in [0,B-1]. All intermediate arithmetic fits u64. The implementation never accumulates an entire unnormalized column of 128 products in a machine word.

At the end of outer row i, position i+n has not been written by an earlier row. Its stored carry can be assigned directly. The initially zeroed 2*n-digit destination and the usual partial-product invariant therefore yield the complete product without dropping high limbs. The second product has a disjoint destination. The comparison scans from the highest limb to the lowest.

The main kernel explicitly clears both scratch-product ranges before multiplying. Constructed fixtures prefill scratch with 255 to exercise this condition. Borrowed helper parameters remain caller-owned; allocating entries end their local loan and drop their owner on every ordinary return. Core admission verifies the resource interfaces; it is not a proof of the compiler or hardware.

## Construction and coverage

Version 1 produced a 284,970-byte HIA source and a 157,010-byte workload. Their inline artifact requests were rejected by the documented 65,536-character interface limit; no candidate or native execution followed those requests.

Version 2 uses a generic run-length limb initializer for repeated constants. It renders 48,865 source bytes and 1,007 operations. The comparison algorithm and the full workload bytes are unchanged. All 326 original case records are retained. Exact function/argument/expected equality reduces them to 164 unique cases; the complete original-to-unique map is retained. The unique cases are split into 95 and 69 cases solely to fit the inline artifact boundary.

Coverage includes original BCE_CLOSED/BCE_ADAM root P(negative) and lower-CVaR comparisons, their aggregate primary deltas, 961-bit constructed rational cases, invalid limbs/signs/denominators, and four dense 3968-bit constructed cases. Python Fraction supplies expected ordering; it does not supply the HIA comparison result.

## Observed attempt, not a completion claim

The second workload's exact Core was admitted. The direct backend emitted a 67,736-byte shared image, SHA256 afb4feccbdbfd0cf2c689e4531fc421f3dbfd98e0f913a734e0b4ebe8fcb92ad, without LLVM or an external assembler. Encoding rederivation passed.

Evaluation terminated with budget_exceeded. The reference VM recorded 65 returned cases, then big_full_carry exceeded the installed 1,000,000-step per-case limit at step 1,000,001. Its report calls this 66 completed cases including the rejected budget outcome. Native execution was not started. Baseline reference observation took 101.459386157 seconds; native time was zero. This is a concrete algorithm/profile performance blocker, not a correctness pass or an argument to remove the reference gate.

The first workload's context creation has an unresolved observation outcome under its original request/job. It has not been replaced with a fresh key. Neither workload is currently claimed as fully natively qualified. No model weights or production slots were adopted.

The 3609-bit actual common-policy coefficients motivate the larger internal representation, but this version has not yet executed those aggregate fixtures. A complete native NDU optimizer, actual checkpoint repair, compiler refinement for these loops/calls, and fresh held-out quality remain separate obligations.
