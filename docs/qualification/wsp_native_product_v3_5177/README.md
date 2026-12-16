# Native research weight transactions in the Runtime module graph

This change connects the measured WSP implementation to the Runtime's actual
module graph and authenticated MCP router. It adds the existing immutable F32
staging owner and the F64 research `wsp_model` transaction owner. The numerical
edit and domain transition kernels execute as qualified HIA images; the host
policy, transport, receipts and ModelStore implementation remain Rust.

## Behavior

`wsp_model` supports `inspect`, `apply`, `reconcile` and `rollback` for an
administrator-installed F64 checkpoint pair. Its public schema accepts a
profile name and versioned model handle, never caller-supplied alleged native
results, an arbitrary executable or unversioned weight bytes. Without an
installed profile the route refuses operations.

The profile binds the actual credential principal, normalized Runtime policy,
feature pipeline, numerical profile, immutable parent/candidate artifacts and
four exact native process requests. Applying a candidate acquires a private
writer lease, stores its original intent, runs the installed HIA edit/gate
workers through the original Runtime backend and consumes their opaque terminal
evidence. A verified negative gate continues the frozen inverse and rollback
sequence. The whole parent artifact must be restored before publishing the
restored state.

The ModelStore uses a complete record hash plus monotonic generation and
revocation counters. Atomic commit records recover both publication windows.
Unknown native results remain pending with the original key and request.
`reconcile` observes those originals and cannot launch a new process. Re-entering
an acknowledged frozen transaction may advance its next unsubmitted stage; it
cannot replace an uncertain original.

The installed F64 profile is a closed, one-cycle AXIS1 research pair whose
changed continuation-bias support is `[97]`. It does not expose a general GPT
planner, install new profiles through MCP, edit arbitrary neural circuits or
select a production trainer/serving checkpoint. Its retained scientific gate
does not replace an independent fresh-world evaluation. `wsp_staged_model`
likewise publishes separate immutable F32 candidates and keeps live model
pointers outside its authority.

## Exact source integration

The public branch base is
`4a9e873cda60eaba4bd26d17059a22933a36b8de`. Its entire `src` tree is
`211cc0a85308839959f39cca90b52c73bea6b2b9`, identical to the actual qualification's
frozen research base `6ca0a2a6dd7404901e49e725b57209ddfa1a4964`. Their Cargo.toml,
Cargo.lock, formatting configuration and `.agents` tree are also unchanged.

All 42 integration files are copied byte-for-byte from the V3 actual source
snapshot, SHA256
`3868477fe15ffbf4cd4bde38f93a92325e25303ddcaf722e876a73dea6ed4ca0`.
The pre-existing source files replaced are `src/mcp/mod.rs`,
`src/mcp/server.rs` and `src/mcp/weight_artifact.rs`. The last file includes the
exact descriptor-bound preview helper used by the compiled staging owner. The complete server diff consists of the two WSP routes,
their catalog entries, the F64 Linux visibility rule and its router test.
The other 39 paths are new WSP source files. No Cargo dependency or unrelated
Runtime implementation is changed. The deferred `runtime_entry.rs` design file
remains outside the module graph; its presence does not enable a production
owner.

`SOURCE_MANIFEST.json` records every byte length, SHA256 and Git blob identity.
`SERVER_INTEGRATION.patch` records the full source diff against the pinned
public base. Historical example/evidence directories remain intact.

## Actual validation and its scope

The V3 original qualification, H job `1a280956e74-10ced-22412`, completed with
exit 0 in 291.263 seconds. It passed formatting, strict all-target Clippy with
all features and with no default features, eleven separate product/router
tests, and a fresh MCP binary build. Every owned child was reaped and every
recorded command exited 0. The actual resulting MCP binary is 94,618,752 bytes,
SHA256 `784ac3dfd25db9c1802d73685411062e15bd0ec861c49f2ac5a8320a57ed0c88`.

The retained V2 failure identified a real router defect: an internally tagged
enum produced a `oneOf` root without MCP's required object type. V3 adds only
the object root to that same derived schema, and its router test compares the
complete schema. It preserves the alternatives, required fields and
unknown-field rejection. V2's original result is retained unchanged.

These eleven tests cover profile/handle binding, rollback/ABA counters, writer
lease lifetime, commit publication recovery, final spawn checks, private file
custody, raw-result exclusion and real router registration. This source
qualification executed no model forward, scientific DP or native HIA call.
Actual authenticated service qualification has its own independently retained
HTTP/SSH/native-job evidence and cannot be inferred from compilation.

The first full public-source CI run identified an integration omission: the
41-file selection missed the compiled `weight_artifact::preview_with_roots`
helper. The original public commit passed gates 1–2 and failed gate 3. The
correction restores that exact qualified helper. Comparing all 532 `src` and
Cargo/build configuration paths found no other difference between the actual
compiled snapshot and that public checkout. The failure remains in the record;
see `INTEGRATION_DEPENDENCY_CORRECTION.md`. A new complete CI run is required
for the corrected commit.

The complete project CI remains a separate required gate: both feature sets'
locked checks and isolated full nextest suites, the release binaries/examples,
and the reference/shipped-binary gates in `.agents/release.md`. The eleven
product tests do not stand in for that matrix. The development branch is not a
release or a production activation.

Original private source/build evidence, including the full 82-member archive
and the preserved V2 failure, is retained at the research commit
[`d94bcbe810c137dc3b05a91f8f299e9796928cb1`](https://github.com/TrillionniumFoundation/heptatrader/commit/d94bcbe810c137dc3b05a91f8f299e9796928cb1).
