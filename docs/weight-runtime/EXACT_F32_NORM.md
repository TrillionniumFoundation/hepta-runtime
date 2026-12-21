# Exact F32 norm in an owned weight transaction

The optional Rust library entry
`mcp::weight_artifact::cohort::patch_with_exact_f32_norm_providers`
connects the integer HIA kernel to the existing cohort owner. It accepts the
existing `PatchParams`, the original transform acquisition, a norm acquisition,
and a workdir. Both acquisitions use the existing owned-slot schema. The cohort
derives request keys and takes the radius from the same patch request.

The existing owner retains complete source and target hashes, exact member and
global Rust budgets, the 1024-element and 32-member limits, the original intent,
staging, publication, readback and inverse restoration. The additional norm
gate runs after the intent is persisted and before both new and reused artifact
branches. The default selection has no additional provider call.

## Exact quantity and wire

The Core source is `hia/native/exact_f32_norm.core.hepta`, SHA-256
`07c7c01b51c4f4421202d47ad6622cc14831bf716016930dd6d3b6fddd4d5c88`.
Its function is `wsp_f32_delta_norm(readbuf, mutbuf) -> u32`.

For finite F32 pairs, the measured integer is
`S = 2^298 * sum((candidate - parent)^2)`. The 80-byte output contains a
72-byte little-endian integer S, a four-byte bitwise changed-word count and a
four-byte pair count. Signed-zero changes count as changed words and contribute
zero norm. The WFN1 input contains magic, count, exact before/after words and a
72-byte cap.

For the existing finite nonnegative F64 radius r, Rust computes
`min(2^576 - 1, floor(r^2 * 2^298))` from its exact bits, without floating
multiplication. Every admitted S is below `2^569`, making saturation equivalent
to the original comparison. The original exact Rust predicate is also required.

The kernel supports at most 4324 pairs, while this transaction retains its
existing 1024-edit cap. This selected wire admits F32 only. It does not cast
F16, BF16, F64/HCSN or arbitrary JSON values.

## Completion and reuse

The original intent holds six norm acquisition, invocation and release records.
A returned Core code of 1, two complete captures, unchanged input and exact
S/count/n equality are required. A confirmed terminal FAIL or UNKNOWN is
recorded and may clean up its original lease; admission still fails. Unknown
termination retains the original owner and lease.

After a confirmed release, re-entry verifies all six immutable intent-bound
records locally. It checks the selected artifact, generation, lease, original
operations, full request bytes, capture digests, all 80 output bytes and
confirmed release. This path issues no acquire, invoke or release. Missing,
changed, failed or UNKNOWN records are rejected.

The original inverse restore remains available without this optional provider.
The implementation digest includes the new source. Old-build journal records
do not acquire cross-version replay or resumption rights.

## Scope and qualification

This is a library route for artifact construction. It registers no MCP tool and
activates no model. Passing norm does not establish rank, L0, protected outputs,
quality, risk or global utility. Omitted coordinates count as unchanged only
because the existing owner verifies the complete declared transformation and
whole-file identities.

A/B parameter-change norm is different from the effective LoRA BA-change norm.
A radius relative to the parent is also different from a radius relative to
another reference checkpoint. Neither distinction is erased by this helper.

The source SHA in the selection binding is an expected requirement. The
constructor and completed-record verifier do not independently establish the
selected artifact's source linkage. The original build, proof, budget, export
and admission evidence must bind that artifact to this source before claiming
the kernel ran. A local shared-object test is not installed-slot qualification.

Thirteen new Rust control functions cover wire boundaries, selected gate
ordering and completed-record reuse. They were not executed during source
preparation; this commit's own normal Rust CI must supply their result.
Local HIA-kernel arithmetic observations do not qualify this new Rust integration,
an installed service, or model quality.
