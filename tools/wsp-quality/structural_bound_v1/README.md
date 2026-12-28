# Native structural call-savings lower bound, version 1

This independent HIA numerical primitive has the fixed sample size n=512.
The Linux x86-64 SysV export is
`wsp_structural_calls_lower_q48(k: u64, j: u64) -> u64`.
The argument order is k, then j.

For 1<=k<=512 and 0<=j<=20, define A=j+10 and m=ceil(A/k). The returned
unsigned Q48 word is exactly:

```text
q = floor((k * 2^50) / (1536 * 2^(j+m))).
```

The decoded rational q/2^48 is a conservative encoding of
tau_j*k/(3*n)*2^-m, where tau_j=4/2^j. Its downward rounding error is strictly
less than 2^-48. Zero successes, k>512, or j>20 return zero.

## Safe arithmetic and actual execution

The Core has 23 operations. It replaces invalid inputs with safe_k=1 and
safe_j=0 before any checked division or shift. This is necessary because SSA
select is not short-circuit control flow. Valid inputs satisfy 1<=m<=30 and
1<=j+m<=50; the numerator is at most 2^59, and the denominator is below 2^61.
The substituted invalid-input calculation uses m=10 before the final zero
selection. No invalid shift, zero divisor or overflow is required.

The actual ELF was emitted with hia-direct and GNU ld 2.42, without LLVM, C,
Rust code generation or an external assembler. Its machine text is 838 bytes
and its function frame is 272 bytes. A sealed memfd loader checks the complete
ELF hash and calls the native function without a host-formula fallback.

| Qualification | Result |
| --- | --- |
| Every k=0..512 and j=0..20 | 10,773 actual native calls, zero mismatches |
| Invalid u64 boundary cases | 149 actual calls, all zero |
| Total native calls | 10,922 |
| Invalid host values refused before FFI | 12 |
| Exact Fraction comparison and conservative rounding | Passed |
| Core admission | Passed |
| Native encoding check | Passed, same-implementation reemission |
| Independent all-input machine refinement | Unsupported: int.div.checked is outside the installed Safe Core |

The oracle derives A by exact comparison with alpha_j=1/(800*2^j), then
constructs the threshold and frequency fractions. It does not merely duplicate
the Core integer expression. Maximum observed rounding error was
1/422212465065984, below 2^-48. Qualification cost was 0.169081 wall seconds
and 0.167187 host CPU seconds. These costs cover numerical qualification, not
model inference or training.

The 55-case WORKLOAD_SERVICE.json is frozen context input and was not
separately benchmarked. It adds no extra native calls to the count above.
The explicit unsupported machine result is preserved exactly; no universal
machine proof is claimed. The invalid-u64 tests provide boundary coverage,
while the 10,773 valid-domain tests exhaust the complete specified domain.

## Reproduce

Sources, qualification summary and artifact pins are public here. ELF/object
binaries and complete per-case observations are retained in the private
research bundle. Supply the retained ELF and a new output directory:

```bash
python qualify_structural.py \
  --native /absolute/path/STRUCTURAL_BOUND.so \
  --sha256 0c762d1229a7f20d04a42750e38ceef33df1cfcd99609d7c496ace79e96a0a01 \
  --output-dir /absolute/path/new-qualification
```

## Statistical and operational boundary

The primitive only encodes a fixed-n expression. Count provenance, IID
sampling, the model-law FOSD theorem, the confidence allocation and its
coverage, policy identity, and auxiliary guard-compute costs remain external.
It does not inspect samples, checkpoints, policies or PMFs.

The referenced structural argument is a separately labelled post-analysis of
existing third-round data. This component draws no new worlds, trains no
model, changes none of the 42 original rejected population quality gates,
registers no new MCP tool, and grants no deployment permission. Existing
quality, clock and FOSD kernels remain unchanged.

Version 2 removes division while preserving the exact numerical specification.
It is a separate candidate with its own native qualification and proof-gap
evidence; this version's successful observations are not overwritten.
