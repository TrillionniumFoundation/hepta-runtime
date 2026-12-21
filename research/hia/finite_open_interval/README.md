# Finite open interval: owned-buffer component

This package supplies a concrete HIA adapter for an exact three-word binary64
comparison. It also supplies a Rust byte codec. The adapter calls the retained
scalar HIA subgraph; the Rust module does not classify floats or provide a
fallback implementation.

The HIA wrapper has completed one independent local build and its 20 fixed
borrowed-buffer checks. The ordinary compiler produced and loaded a new ELF
image, all 20 calls returned with the declared results, and all original input
and guard bytes were preserved. The Rust codec and installed Runtime integration
have separate validation requirements. The module remains an unregistered
component; it grants no model-edit, adoption or production authority.

## Fixed wire

The selected borrowed-buffer HIA function is `wsp_finite_open_interval_v1(readbuf, mutbuf) -> u32`.
The selected compiler must expose its ordinary borrowed-buffer ABI. The expected
native ABI has two pointer/length pairs and a packed `u64`: high 32 bits are
the ABI refusal code and low 32 bits are a Core result only when ABI status is
zero. The actual symbol and ABI must come from the new emitted export map;
a scalar function pointer is never cast to this type.

This wrapper deliberately has no Core `exports(...)` declaration. In the
ordinary direct compiler, such a declaration is reserved for scalar signatures;
borrowed-byte admission also requires it to be absent. The external opt-in
manifest must select `(("wsp_finite_open_interval_v1", 64),)`. The 64-byte
per-range ABI bound is stricter than the original 1 MiB maximum and still admits
the fixed 33-byte malformed input control; Core requires 32/8 for valid packets.
It does not change the Runtime 128 KiB bound.

With no scalar export filter, the unchanged scalar helpers `f0`, `f4` and
`f5` are also public scalar entries under the ordinary compiler's rule.
A new build must bind exactly the four symbols `f0`, `f4`, `f5` and
`wsp_finite_open_interval_v1`. The fixed native observer calls only the
borrowed-buffer entry; it must not hide or mislabel the other exports.

| Buffer | Byte range | Meaning |
| --- | --- | --- |
| Read-only input, exactly 32 bytes | 0..4 | ASCII `FIO1` |
| Read-only input | 4..8 | Unsigned LE32 word count, exactly 3 |
| Read-only input | 8..16 | Lower endpoint: unchanged LE64 bits |
| Read-only input | 16..24 | Candidate: unchanged LE64 bits |
| Read-only input | 24..32 | Upper endpoint: unchanged LE64 bits |
| Mutable output, exactly 8 bytes | 0..4 | Complete Core status as LE32 |
| Mutable output | 4..8 | Unsigned LE32 word count, exactly 3 |

For a valid packet, the Core returns 0 for a finite nonmember, 1 for a finite
strict member, and 2 if any input is nonfinite. Signed zeros compare equal.
Reversed/equal endpoints return 0 whenever all inputs are finite. The wrapper
does not round, normalize, or convert the three words to host floating point.

Malformed shape/header returns the new code 3. If output length is exactly 8,
the body clears all eight bytes before examining the input; malformed input
therefore leaves eight zero bytes. If output length differs from 8, the body
returns 3 without accessing either buffer. ABI refusal happens outside the Core
and must never be reinterpreted as a Core result. An alias refusal must preserve
all input/output bytes under the original ABI; this wrapper has no permission
to weaken that rule.

## Reused source, new composition

The scalar functions `f0`, `f4`, and `f5` are copied without changing a byte
from the retained scalar component. Its original complete source SHA-256 is
`2e7caefb16b2cf99ddc5289b24d8baaae89e973e980e8a0b0c551f8775c826af`.
Functions `f4` and `f5` also exactly match the existing Runtime
`hia/native/finite_binary64.hepta`. The wrapper reuses that file's unchanged
`f1` (LE64 load) and `f3` (LE64 store). It adds only shape/header admission,
three fixed loads, the scalar call, and one eight-byte receipt store.
The complete per-function commitments are in `SOURCE_LEDGER.json`.

The existing finite binary64 entry is a three-buffer arithmetic dispatcher,
including an operation-4 two-word comparison. It is not the exported
three-scalar open-interval entry or this two-buffer FIO1 interface. We retain
the original arithmetic rather than add another comparison algorithm.

## Actual Runtime integration boundary

At Runtime base `665546842b2306f9e6ac0d45d3ab678fa67abacf`,
`src/mcp/weight_artifact_hia_owned_norm.rs` already uses one `BufferKind::Read`
and one `BufferKind::Mutable`. The real
`hia_provider::owned::OwnedSlot::invocation_request` and `invoke` support this
shape through complete bounded byte snapshots. FIO1 uses 40 input/output bytes,
within the existing 128 KiB aggregate bound.

The existing owner would construct two ordinary arguments from
`PreparedRequest::input()` and `initial_output()`, using the function constant
from `rea_model::finite_interval_wire`. It must freeze the exact request in its
original durable intent before calling the original provider. Only after an
`Invocation::Returned` may it pass `returned.code` and all
`returned.buffers` to `validate_owned_captures`. Pending, unknown, rejected,
or released observations retain their original owner and cannot be converted
into a new attempt.

The codec checks the exact two-buffer count, complete readonly input equality,
exact eight-byte output, status agreement, count field, and known codes. Its
receipt is explicitly `WireConsistencyOnly`: an internally consistent tuple
does not prove the HIA answer or authenticate a source/artifact/lease.
`NonfiniteInput` remains a refusal for any finite-membership consumer.

This patch deliberately does not append a new cohort phase. The current
checkpoint owner has no FIO1 acquire/invoke/release records, no admitted choice
of these endpoint bytes, and no established linkage from a selected artifact to
this new kernel. A consumer needs those explicit bindings before using this
component as an additional conjunct. Existing norm, rank, L0, support, quality,
atomic publication and full rollback rules remain in force.

The current scalar-call profile admits only its recorded single-block finite
domain. Neither the scalar result nor this new buffer adapter expands that
profile. Actual owned-byte source/IR/effect/export admission, artifact
verification, adoption, lease ownership and provider execution still belong to
their original services.

## Source placement and ledgers

This source is intentionally located under `research/hia/finite_open_interval/`,
beside the repository's existing standalone HIA research components. It is not
listed as a native Runtime service member. Its explicit new source ledger
commits the complete wrapper/codec/fixtures and the exact upstream templates.

Adding a file directly under `hia/native/` would also enter exhaustive native
source readers. The `native/runtime_mcp_sources.json` closure is generated by
source relations and exact historical inverses; editing its rows alone does
not register or qualify a member. The imported `CONTINUATION_INPUTS.json` is an
origin ledger and must not be rewritten as though a new file had been imported.
A future service-member integration must update the actual source relation and
its consumers, preserve every historical input/inverse, and acquire fresh
qualification. No service registration, image count, production flag, historical
ledger, compiler permission, or resource limit is changed here.

Wiring the two new Rust source files into `rea_model.rs` changes the Rust source
closure. A rebuilt binary and any implementation-digest binding require fresh
original admission; this patch does not reuse an old binary or old intent as
proof of its own identity.

## Fixed validation scope

`CONTROLS_PLAN.json` freezes 13 semantic cases from the scalar specification,
six malformed-wire cases, and one direct-ABI alias refusal. The independent local
run completed all 20 calls: 19 had ABI status zero and the alias case returned
ABI status four without changing the allocation. The expected-case plan remains
immutable data. The eight sibling Rust test functions
cover only request/receipt bytes, refused/unknown statuses, complete captures
and source commitment; they do not execute HIA.

The existing actual native Rust tests use separately admitted image manifests
and are explicitly ignored by the ordinary suite. No arbitrary loader or
synthetic lease is added for this component. New native ABI and original-owner
end-to-end observations are required separately. Source-level checks do not
replace them or imply model/trading quality.

## Local component observation

The local observation binds the full HIA source SHA-256
`c7110298418822d47f138791e88303348c03df089590b5114af3d93634cbca62`
and the ordinary compiler source commit
`e778b4b6b0aac9b574f3d836e244cfbcdbd5b62d`. The canonical Core was 14,585 bytes
with SHA-256 `c348394841bd4142bd792eff2f6317faa0ded1309a744fd3318ba9246f7c3314`;
the new ELF shared object was 19,576 bytes with SHA-256
`40b0436bc2217e3cf388c07df9681271e98d64e8563cf371039c6e6b1d3e75fd`.
All four expected exports were observed. Only the borrowed entry was invoked.

The parent, worker and final receipts were complete and the process exited zero.
The complete observation contains 33 files (575,441 bytes), plus 658 returned
stdout bytes. Source and tool bindings matched before and after execution.
The serialized evidence bundle is identified by SHA-256
`ecfc89b38e2baa9ae83b809160494001b6382b6e1447a3eef66833ef2c36607c`.
This establishes the declared fixed local component controls. It does not
qualify an installed provider, the Rust codec, a checkpoint edit, or model quality.
