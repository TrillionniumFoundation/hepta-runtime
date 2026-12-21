# Typed effective-LoRA norm wire

The library module `hepta_runtime::mcp::weight_effective_lora_wire` is a pure
codec for `WLN1`. It constructs complete requests and checks complete captured
bytes for the function `wsp_effective_lora_delta_norm`. It neither executes a
kernel nor grants authorization to use a result in an edit transaction.

The existing `WFN1` flat-parameter norm is a separate API. Its 72-byte integer,
scale 2^-298 and 80-byte output cannot be substituted into this interface.

## Quantity and types

For finite F32 factors interpreted as exact real numbers, the declared kernel
reports

`S = 2^596 * ||B1*A1 - B0*A0||_F^2`,

where A0 and A1 have shape [r,d], B0 and B1 have shape [m,r], and multiplication
and subtraction in this formula are exact real operations. This is not a claim
about rounded F32 matrix multiplication, base-plus-adapter materialization,
forward execution, or any unencoded LoRA scaling factor.

The closed dimensions are 1 <= m <= 4, 1 <= d <= 768, and 1 <= r <= 2.
`Dimensions::nominal_endpoint_rank()` means factor width only.
`rank(B1*A1-B0*A0)` can be as large as 2r. For example, two rank-one endpoints
can differ by diag(1,-1), whose rank is two.

`EndpointF32Le` requires both entire row-major factors at one endpoint.
Missing, truncated, padded-to-fit, NaN or infinity inputs are refused. It does
not infer which checkpoint tensors represent A and B. The original checkpoint
owner must establish that mapping, scaling convention and full storage identity.

`AbsoluteSquaredCap::from_unsigned_le(-596, bytes)` requires exactly 144 bytes.
All 1152 cap bits are retained. There is no default cap, no clipping, no automatic
flat-radius conversion, no relative-denominator inference and no zero substitute
for missing evidence. A literal zero cap is representable only when explicitly
supplied; its existence in synthetic fixtures does not authorize that cap for a
real candidate.

## Complete input layout

All integer header words are unsigned little-endian u32. All factor words are
finite IEEE binary32 in little-endian storage. Both endpoints have the same
dimensions.

| Field | Byte offset | Byte length |
| --- | --- | --- |
| ASCII WLN1 | 0 | 4 |
| m | 4 | 4 |
| d | 8 | 4 |
| r, nominal endpoint factor width | 12 | 4 |
| A0, row-major [r,d] | 16 | 4rd |
| B0, row-major [m,r] | 16 + 4rd | 4mr |
| A1, row-major [r,d] | 16 + 4r(m+d) | 4rd |
| B1, row-major [m,r] | 16 + 4r(m+d) + 4rd | 4mr |
| Explicit absolute squared cap C | 16 + 8r(m+d) | 144 |

The only admitted total length is 160 + 8r(m+d), ranging from 176 to 12512 bytes.
The decoder checks the complete length before slicing factor regions. The
builder copies exact bytes and performs no F32 arithmetic or rounding.

The complete endpoint may have 1544 factor words. This measurement extent does
not authorize 1544 edits. The existing cohort still limits a transaction to
1024 total edits and 32 unique tensor members. A future owner must distinguish
complete unchanged factor words from actual requested edits.

## Complete output and status

| Field | Byte offset | Byte length | Required check |
| --- | --- | --- | --- |
| Reported S | 0 | 144 | Unsigned LE, scale 2^-596, high 28 bits zero |
| Raw changed factor-word count | 144 | 4 | Exact match to both complete endpoints |
| m | 148 | 4 | Exact match to input |
| d | 152 | 4 | Exact match to input |
| r | 156 | 4 | Exact match to input; not delta rank |
| Scratch | 160 | 2592 | Every byte zero |

The exact output length is 2752. A valid status and the first 160 bytes alone are
insufficient: all scratch bytes are checked and the complete output is retained.

Finite binary32 factors have integer units `a=x*2^149` satisfying
`|a| <= U=(2^24-1)*2^253 < 2^277`. An entry of the integer effective difference
has magnitude at most `2rU^2`. Thus

`0 <= S <= 4*m*d*r^2*U^4 <= 49152*U^4 < 2^1124`.

The parser checks `output[140] & 0xf0 == 0` and bytes 141 through 143 equal zero.
This necessary range check is not an independent computation of S.

The qualification wrapper packs ABI status in the high 32 bits and the Core code
in the low 32 bits. `NativeCallStatus::from_packed_u64` only decodes those bits;
it has no pointer or execution facility. The owned provider has a separate typed
terminal protocol. A future integration must map that original protocol only
after the provider confirms a complete return.

- Nonzero ABI status: every output byte invalid.
- Core 2 or another unrecognized code: every output byte invalid.
- ABI 0, Core 0: a valid report only when the full integer S is greater than C.
- ABI 0, Core 1: a valid report only when the full integer S is less than or equal
  to C. Equality passes that reported comparison.

`PreparedRequest::check_complete_captures` first requires the returned input to
equal all prepared bytes, including the cap. It checks the complete output,
shape/count, finite-domain bound, scratch and reported comparison. It hashes the
complete request and output and retains all output bytes.

**An `Ok(WireReceipt)` is not a budget-pass predicate.** Both valid Core 0 and
valid Core 1 reports return `Ok`; the result preserves an explicit
`ReportedCapComparison::Above` or `WithinOrEqual`. Failed or UNKNOWN native
execution is never replaced with an all-zero measurement.

## Receipt boundary

`WireReceipt` has private fields and no `Deserialize` implementation. Its only
scope is `WireConsistencyOnly`. It exposes the reported integer bytes, exact
explicit cap, complete output and integrity digests. Those digests bind bytes;
they are not execution authority or proof that the bytes came from a kernel.

In particular, this module does not recompute S. A fabricated but internally
consistent output can satisfy a binary codec. Before using a report as a trusted
kernel measurement, the original admitted owner must bind actual source,
compiler/build, artifact, profile, function, original request, lease, returned
captures and terminal observation. Comparing the exported
`DECLARED_CORE_SOURCE_SHA256` string proves none of that linkage.

No receipt asserts raw factor L0, effective-matrix support/L0, delta rank,
protected-state success, original model quality, production activation or complete
rollback. Raw changed words include +0/-0 differences. Gauge-equivalent factors
can have changed words and an exactly zero effective difference.

## Why the present cohort is not wired to this codec

| Existing interface | What it actually supplies | What cannot be inferred |
| --- | --- | --- |
| `cohort::PatchParams` / `Member` | Whole source commitment, named sparse element edits and flat radii | Four complete factor endpoints, factor pairing/scaling and an authorized effective cap |
| `weight_tensor::ByteChange` | One admitted element's source/replacement bytes and file offset | Unedited factor words and matrix semantics |
| `Transform::check_budget(changes, intent)` | Original intent and combined sparse changes | Complete factor payloads or a full-W denominator |
| `ProviderSelection::with_exact_f32_norm` | Explicit existing WFN1 selection | WLN1 function, width, semantics or source/artifact admission |
| `norm::Selection` / `verify_completed` | Six original flat-norm request/observation phases and exact reuse | A distinct effective-norm call under that same original owner |
| `hia_provider::owned` | Existing selected release, authority, original operation, lease and complete captures | Qualification merely from a declared Core source hash |
| `restore_with_state_backend` | Entire original artifact, exact inverse edits and original whole-file hash check | A rollback proof from a norm receipt |

A writable integration needs reviewed request fields for the complete factor
mapping, an explicitly authorized cap for this same mathematical quantity and,
if relevant, a bound full-W denominator/materialization contract. It must retain
all original flat checks and add a distinct, source-bound evidence phase inside
the original intent. The new codec/Core/source and selected artifact must be
bound there before any effect.

The existing acquire/invoke/release lifecycle and original request keys remain
the only authority. UNKNOWN termination retains its original owner and lease;
a codec error is not permission to replay, rekey, release or replace it.
Completed reuse must validate the original complete records. It cannot skip
validation because target bytes already exist or treat a released old lease as a
new active capability.

The original rank, L0, protection and model-quality conjunctions remain required.
The original full-artifact/inverse/identity evidence also remains required for
rollback. No weaker surrogate check is introduced here.

## Source integration and qualification

The new pure public module is declared in `src/mcp/mod.rs`. It does not add an MCP
tool, provider selector, loader, raw native entry, worker or effect owner.
`weight_artifact.rs` and all files listed in the existing cohort's
`include_bytes!` implementation digest remain unchanged. That preserves that
listed source closure; it does not prove binary identity after a rebuild.

There are 16 fixed synthetic test methods. They cover exact layout, the smallest
subnormal product, equality/above/below comparison, gauge cancellation, nominal
rank versus delta rank, maximum transport extent, missing and malformed inputs,
flat-wire confusion, full input echo, native/UNKNOWN status, entire output
metadata, scratch, high bits and retention of all cap/output bytes. They call no
native kernel, model, provider or numerical oracle.

This source package has not been Rust-compiled, formatted by rustfmt, tested or
installed. Normal repository validation and any owned-service qualification belong
to the original build/admission owner. Neither a synthetic fixture nor a previous
kernel test substitutes for that qualification.
