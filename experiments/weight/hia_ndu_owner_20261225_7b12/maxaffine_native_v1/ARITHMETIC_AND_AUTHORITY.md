# Native Q48 max-of-dot contract

This profile executes the coefficient tensors. It does not accept externally
computed dot products as native results. Its numerical claim is an enclosure of
the frozen rational max-affine head at a supplied enclosed belief. The owner
observes this head; it grants no parameter or policy promotion authority.

## Exact owner representation

Let `Q = 2^48`. A coefficient endpoint is a signed integer `k` satisfying
`-24Q <= k <= Q`. The existing parameter owner stores the binary64 value `k/Q`,
not the physical value `k`. The largest allowed magnitude is
`24Q = 6,755,399,441,055,744 < 2^53`, so its integer significand is exact.
The smallest nonzero magnitude is `2^-48`, which is normal binary64.

`endpoint_codec.encode` constructs sign, exponent and significand with integer
operations. For each actual endpoint the adapter checks both
`decode(encode(k)) == k` and `Fraction(actual_binary64) == Fraction(k,Q)`.
No assertion that every dyadic rational is exactly representable is used.
The native decoder accepts only canonical positive zero or normal exponent
words 975 through 1027 whose discarded low significand bits are zero. It then
checks the signed domain. Negative zero, NaNs, infinities, subnormals, off-grid
values, reversed pairs and pairs wider than one Q48 unit are refused.

The belief has 33 nonnegative endpoint pairs in `[0,Q]`. Each pair has width at
most one unit, and the lower and upper endpoint sums must enclose `Q`. Exact
normalization belongs to the frozen source adapter. The native test on interval
sums is a necessary enclosure condition; it does not establish a unique
normalized underlying distribution on its own.

## Directed multiplication without floating arithmetic

For a coefficient magnitude `m` and a nonnegative belief integer `b`, use radix
`B = 2^24` and split `m = mh*B + ml`, `b = bh*B + bl`. The exact product has
quotient and remainder at scale Q:

```
low   = ml*bl
cross = mh*bl + ml*bh
tail  = (cross % B)*B + low
q     = mh*bh + cross//B + tail//Q
r     = tail % Q
```

Under `m <= 24Q` and `b <= Q`, `cross < 25Q < 2^53` and
`tail < 2Q = 2^49`. Each individual multiplication and addition fits unsigned
64 bits. The quotient is at most `24Q`. Directed rounding adds one to its
magnitude exactly when the remainder is nonzero and the requested upper/lower
direction is away from zero. Applying the sign then gives exact floor or ceil
of the signed product divided by Q.

For each coefficient-belief interval, the kernel evaluates the extremal
products with directed rounding. Nonnegative belief permits choosing the
proper belief endpoint from the coefficient sign. The independent Python
reference instead evaluates all four exact rational corners. Equality of the
entire native output to that reference is checked during qualification.

Each scaled term is in `[-24Q,Q]`, so a 33-term sum fits signed 64 bits
(`33*24Q < 2^58`). One coefficient width is at most `1/Q`, one belief width is
at most `1/Q`, and the two physical magnitudes are bounded by 24 and 1. Their
unrounded product range is at most `25/Q`. Two outward roundings add less than
`2/Q`. The declared conservative per-dot bound is therefore less than
`33*28/Q = 924/Q`. It intentionally leaves slack relative to the tighter
termwise inequality.

## Maxima and action certification

For vector enclosures `[L_j,U_j]`, the action value enclosure is
`[max_j L_j, max_j U_j]`. The vector attaining the lower maximum may differ
from the vector attaining the upper maximum. Both native indices are returned;
no single-vector substitution is made. The same identity combines complete
consecutive chunks, so chunking does not change the enclosing action interval.

The host certifies the original first-index strict-greater action rule. A
candidate action `a` is certified only when its lower bound exceeds every
earlier action's upper bound and is at least every later action's upper bound.
If that condition fails, the result is unresolved. This is an interval proof
of an argmax, not a floating tolerance or a change in the tie rule.

## Bounded execution

The descriptor is 912 bytes. One call has 1 through 64 vectors, 33 coordinates
per vector and two binary64 endpoint words per coordinate. The largest weight
buffer is 33,792 bytes and the largest output is 1,440 bytes. Both remain below
the existing 65,536-byte borrowed-buffer extent. The existing formal VM step
limit is unchanged. Larger action groups are split into complete, ordered
chunks; their maxima are combined only after every chunk is present.

All descriptor, belief and coefficient checks run before the first output
write. Qualified refusals preserve the entire initialized output. Read-only
inputs and disjoint buffers are enforced by the owner/runtime ABI. The kernel
does not establish pointer non-aliasing by itself. It checks identity fields
and profile constants, while the owner verifies actual retained artifact
bytes and their SHA identities; nonzero descriptor hashes alone do not prove
that an input has the asserted content.

## Scientific and transaction boundaries

The supplied alpha head uses the frozen checkpoint-word transition and
confusion matrices after exact rational row normalization. It is a new
reference architecture. The values include the present and future decision
costs; no extra `c`, rho/A or continuation normalization is applied here.
The current native observation covers the three declared depth-two roots.
It does not execute the early depth-zero leaves or a full-horizon circuit.

Each coefficient chunk has an immutable generation-zero F64 owner. The
composite binding includes the complete ordered source manifest, code lease,
physical owner identities and durable observation directory. Missing,
duplicated, reordered or replaced ownership is rejected before invocation.
An exclusive intent and per-call before/after records prevent an interrupted
observation from silently starting again. A completed result can be replayed
only after persistent owner and log-integrity checks; replay performs real
SQLite and log reads even when it needs no native or artifact-backend calls.

This is a complete read-only observation across independent owners. It is not
an atomic multi-owner update. No fitting loss, exact arithmetic result or
action agreement authorizes a model promotion. End-to-end quality evidence
requires its own data and policy identity, budgets and acceptance contract.
