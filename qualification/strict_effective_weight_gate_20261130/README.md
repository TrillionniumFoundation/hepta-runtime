# Strict effective-weight norm gate

This isolated, dependency-free Rust crate checks a narrowly defined numerical
admission condition on an immutable parent/child pair of effective F32 weights.
It does not run a model, change any parameters, grant trading authority, or
establish model quality. The pure library has no I/O.

The motivating defect is a boundary disagreement between the norm of real F32
effective-weight changes and the norm obtained after separately rounding parent
and child weights to nearest Q32 integers. A rounded edit can pass even when the
original F32 edit exceeds its cap. The public tests contain two F32 scalar pairs
that demonstrate both a false acceptance and a false rejection. No private
checkpoint, model coordinates, or private data is included in this crate.

## Proof of the outward bounds

For each original finite F32 value `w`, bit decoding computes the exact integers

```
L(w) = floor(w * 2^48)
U(w) = ceil(w * 2^48)
```

This is a directed interval; it is not a nearest-rounded point estimate. For a
parent `p` and child `c`, the true scaled difference is contained in

```
[ L(c) - U(p), U(c) - L(p) ].
```

The minimum square of an interval crossing zero is zero. Otherwise its minimum
is the square of the endpoint closest to zero. Its maximum is the larger endpoint
square. Dividing those extrema by `2^32`, rounding the lower endpoint down and the
upper endpoint up, bounds the original squared value times `2^64`.

The implementation performs this division **per coordinate, before summation**.
Summing the outward bounds gives intervals for the original full parent squared
norm `P` and the original masked change squared norm `D`, at the same scale.

For a layer, the desired cap is `D <= P / 40000`. The global cap is
`sum(D) <= sum(P) / 160000`. Therefore:

```
PASS          only if D_upper * multiplier <= P_lower and P_lower > 0
REJECT        only if D_lower * multiplier > P_upper
REQUIRE_EXACT otherwise
```

The last outcome grants no admission. It preserves uncertainty when the interval
cannot decide the inequality. The computed bounds need not equal exact floor and
ceil of the true norms when an F32 value is not an exact Q48 point. They always
contain them. Both public cap-boundary examples are exact Q48 points, so the
outward computation decisively rejects the old false acceptance and accepts the
old false rejection.

## Arithmetic domain

Inputs must be finite F32 values with absolute value at most `8192`. All target
tensors together have at most `2^20` coordinates, and the complete allowed edit
mask has at most `4096` coordinates in at most `64` named targets. The library rejects wrong lengths, invalid
masks, zero parent norms, and every changed bit outside the mask.

Within this domain, Q48 endpoints have magnitude at most `2^61`, and difference
endpoints have magnitude at most `2^62`. A single endpoint square is at most
`2^124`, which fits signed `i128`. After outward division by `2^32`, a difference
square is at most `2^92`. At most `4096` edits sum to at most `2^104`; multiplication
by a gate smaller than `2^18` stays below `2^122`. Parent sums are at most `2^110`.
All additions, subtractions, products, and left-shift factors are checked. An
overflow or domain violation returns an error and grants no admission.

## Complete target identity

`LayerResult` has private fields and can only be obtained from `inspect_pair`.
The aggregate function requires both those reports and the complete preregistered
`Spec` set. It checks every identity exactly once, rejects missing or additional
reports, requires the original shape and exact mask, and recomputes each layer's
verdict. Registered target identities must also be unique. Thus adding repeated
zero-edit parent tensors cannot dilute the global denominator. The CLI always
supplies its fixed complete set of three targets.

The caller must authenticate the target contract and file identities externally;
choosing a new target set is a new contract, not a numerical edit operation.

## Build and public qualification

```
cargo test --manifest-path Cargo.toml
cargo build --release --manifest-path Cargo.toml
target/release/hepta-strict-weight-gate self-test
target/release/hepta-strict-weight-gate scalar 3a83126f 3a83ba35
target/release/hepta-strict-weight-gate scalar 3a8398a6 3a844117
```

The crate declares its own workspace and has no dependencies. Integration tests
are in `tests/core.rs`; they cover the two boundary defects, unresolved subnormal
inputs, sign symmetry, the numeric domain, checked arithmetic, masks, dimensions,
and the tighter global cap.
They also cover duplicate zero-edit anchors and complete target identity/mask
binding; the public report type cannot be fabricated through field construction.

## Private local oracle

The CLI accepts a caller-specified directory containing a bounded `files.tsv`
header and six fixed little-endian F32 files:

```
scorer_1_parent.f32le  scorer_1_child.f32le   # each 768 x 768
scorer_3_parent.f32le  scorer_3_child.f32le   # each   1 x 768
act_head_2_parent.f32le act_head_2_child.f32le # each   2 x 256
```

The manifest must contain exactly the header
`layer<TAB>kind<TAB>file<TAB>bytes<TAB>sha256<TAB>rows<TAB>cols`, with one record for
each of the six fixed targets. Its path strings cannot select arbitrary files.
The CLI checks the header, complete record count, known names, shapes, byte counts,
SHA256 syntax, regular-file type, exact input lengths, and all numerical domains.
It reads no remote metadata or other files.

**Content authentication is external.** SHA256 syntax alone authenticates nothing.
Before production use, the caller must bind the six file contents to the approved
checkpoint, adapter, source versions, and masks with a trusted digest verifier.
This demonstration CLI neither implements SHA256 nor claims to provide a
race-resistant filesystem authority layer. Local oracle files are kept private;
only this source crate and its public scalar examples need to enter CI.

```
target/release/hepta-strict-weight-gate actual /path/to/private/q32_oracle
```

Output contains aggregate norm intervals and admission states. It contains no
individual weight values. `PASS` is a numerical result; `REJECT` and `REQUIRE_EXACT`
are also successful evaluations of the question, not process crashes. Callers
must check the explicit status field; the process exit code alone is insufficient
for admission.
