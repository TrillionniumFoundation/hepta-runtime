# HIA integer projection V1 — source-only ABI

This is a new, isolated HIA primitive proposal. It is not an installed provider,
not a Rust forward implementation, and not the full26-limb compiler. There has
been one source-text authoring run and no HIA parse, native build, target call or
reference evaluation. The52-case plan is unexecuted.

## Target and implementation identity

The source is explicit `hia-asm.v1 hepta.hia.program.v8`, using only integer and
boolean primitives also present in the pinned main-v9 catalog. The proposed
qualification compiler is `TrillionniumFoundation/Hepta` at
`a2bc7dd6d479ca667098b83bc4c9fcce87e92580`, direct Linux x86-64 LP64 backend.
All actual compiler sources, selection owners, linker and host pins must be
frozen separately before any build. No supplied context authorizes execution.

There are six Core functions,55 blocks and242 typed operations in the authored
source. The explicit public export list has exactly these two names:

1. `uint64_t wsp_div24_u128(uint64_t nh, uint64_t nl, uint64_t dh, uint64_t dl)`
2. `uint64_t wsp_f32_project64(uint64_t magnitude, uint64_t denominator,
   uint64_t control, uint64_t lower_rank, uint64_t upper_rank)`

The four `ip_*` helpers are internal. The actual ELF symbol inventory must still
be read and matched before target calls. All return bits are significant; a
32-bit ctypes default return type would be invalid. Inputs are ordinary scalar
words. No foreign buffers, borrowed memory, caller pointers, byte endianness
transport, or hidden host computation is part of either target entry.

## Exact two-limb small quotient

`N = nh*2^64 + nl`, `D = dh*2^64 + dl`. All four words range over the complete
unsigned64-bit domain. If D is positive and q=floor(N/D)<2^24, the return is:

- bits0..23: q;
- bit24: one iff the exact remainder N−qD is nonzero;
- bits25..63: zero.

The target retains both remainder limbs internally and uses them for the
sticky bit. It does not export the complete remainder, and a successful call
does not by itself qualify a general-purpose wide rational API.

Refusals are exact full64-bit values: `0x8100000000000000` for D=0, and
`0x8200000000000000` for q≥2^24. The denominator check comes first. The finite
loop considers candidate quotient bits24,23,...,0; bit24 is solely the capacity
gate, never part of a successful quotient. A denominator shifted beyond128
bits is correctly treated as larger than every possible numerator; its
wrapped low words are not used for a subtraction.

## Signed rational F32 projection

The control word has exactly four fields:

|Bits|Meaning|
|---|---|
|0..10|scale_code in0..1024, exponent e=scale_code−512|
|11|negative flag s|
|12|closed flag c|
|13|direction:0=GE,1=LE|
|14..63|zero|

The mathematical threshold is the exact rational
`v = (-1)^s * magnitude / denominator * 2^e`, with an arbitrary unsigned64-bit
magnitude and a positive unsigned64-bit denominator. No hardware floating
point is used. This range reaches all finite F32 binades, but it does not
represent arbitrary1617-bit/1075-bit inverse cuts; values outside this input
representation must be refused by a future adapter, never rounded or truncated.

Let K=`0x7f7fffff`, M=`0xfefffffe`. Finite numeric F32 ranks are0..M. A negative
finite word with magnitude bits m has rank K−m; a nonnegative finite word has
rank K+m. Both storage zeros have the single numeric rank K. This primitive
does not choose a storage word or a model candidate and does not preserve an
incumbent negative-zero storage convention.

The input interval is a nonempty closed rank interval0≤lower≤upper≤M. The
output is its exact intersection with `w≥v`, `w>v`, `w≤v`, or `w<v` according
to direction and closure. In a nonempty result, bits0..31 contain the lower
rank and bits32..63 contain the upper rank. Empty is exactly
`0x0000000000000001`, the otherwise invalid pair(lower=1,upper=0).

Invalid inputs return a disjoint error encoding with upper32 bits all ones:

|Full return|Reason, in validation order|
|---|---|
|`0xffffffff00000001`|zero denominator|
|`0xffffffff00000002`|reserved control bits or scale_code>1024|
|`0xffffffff00000003`|inverted or nonfinite-rank input domain|
|`0xffffffff00000004`|internal bounded-quotient/grid invariant refusal|

The last code is defensive; no admissible mathematical input is expected to
reach it. The functional plan must not manufacture private helper states to
claim coverage of that branch. A finite empty intersection is successful
mathematics, not an invalid-input refusal. Thresholds beyond either maximum
finite value produce the correct empty/full half-line intersection; the
threshold is never clamped to a finite value and infinity is never returned.

## Environment, counters and claims

Both entries compute integers only. Their mathematical meaning is independent
of FE rounding mode, DAZ and FTZ; future qualification must nevertheless report
the actual architecture, integer widths, ABI, full return words and saved
caller-state checks. No present declaration proves a foreign host is x86-64
LP64. HIA `checked` and `wrap` operations are deliberately distinct.

The observed live-v8 profile is integer/bool scalar with at most one scalar
result. Its stored independent-refinement mode is one unsigned **acyclic**
function, at most6 arguments/64 operations/16 blocks. This proposal has loops
and internal calls and is outside that refinement mode, even though its public
argument/result shape fits the scalar ABI. Finite reference/native agreement
would not prove all-input machine refinement. The live backend describe's
historical job failed with a missing interpreter; readable profile artifacts
do not establish that the current installed execution path is usable.

All production, installed-provider, full26-limb, whole147-state planner,
model-quality, NDU-optimality and universal-machine-proof claims remain false.
