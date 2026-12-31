# Independent review: binary64 cohort budgets

Reviewed on 2026-12-30 (America/New_York), by the checkpoint workstream. This is
a source and mathematical review. It does not report a Rust test run, full
repository build, native-owner qualification, or installed-runtime change.
The implementation was split into a dependency-free arithmetic module during
review; both that module and its serialization adapter were read afterward.

## Numerical result

No defect was found in the finite binary64 norm decision. In units of
`2^-1074`, the largest finite magnitude is `(2^53 - 1) * 2^2045`, which is
strictly below `2^2098`. A difference is strictly below `2^2099`; summing at
most 1024 squared differences requires fewer than `2^4208` integer units of
`2^-2148`. The 66 u64 limbs provide 4224 bits. The largest permitted sum,
1024 opposite-maximum differences, is exactly
`2^4208 - 2^4156 + 2^4102`, and therefore has 4208 significant bits.

The normal exponent shift `raw_exponent - 1` and subnormal shift zero match
these units. Sign-dependent magnitude addition/subtraction is exact, including
both signed zero representations. Carry/borrow propagation is consistent with
base `2^64`. Each schoolbook multiplication accumulator is bounded by
`(2^64 - 1)^2 + 2*(2^64 - 1) = 2^128 - 1`. Finite F32/F16/BF16 values embed
exactly in binary64, including half subnormals. NaN and infinity inputs remain
rejected. A nonnegative finite F64 radius is squared in the same integer
domain. No rounded floating subtraction, norm accumulation, or square root is
needed for acceptance.

The adapter returns the same receipt fields and propagates a concrete error
implementing `std::error::Error`. The arithmetic source is also included in
the journal implementation fingerprint. The declared Rust API usage is
compatible with the project's pinned Rust 1.95, but only actual CI can qualify
the complete repository and pinned toolchain.

## Compatibility result and required distinctions

Old retained manifests store their budgets as untyped JSON values. Readback
checks the stored manifest identity and full candidate bytes before returning
them. Therefore old `-298` budget units can remain readable without conversion
to `-2148`, provided all original schema fields and request validation remain
valid. New reverse operations may produce a new manifest with the new exact
arithmetic while preserving the original model bytes on restoration.

This does not imply cross-build retry compatibility. The journal binds
implementation bytes, and newly generated F32-only manifests also have a new
budget representation. An old same-key mutation attempt must be refused by
the changed intent. Reconciliation of an incomplete old operation requires
its original implementation and retained request identity; a new key is not
a retry workaround. The runtime documentation now makes this distinction.

## Two proposed migration regression tests

These are test specifications for the owning agent to incorporate into the
existing sibling test module. They have not been executed in this review.

### 1. Legacy F32 artifact read and reverse-restore

Construct a private, singly linked, mode-0600 retained cohort fixture with
the original F32 payload and the old serialized budget fields, including
`squared_update_unit_exponent = -298` and the old arithmetic identity. For an
explicitly generated compatibility fixture, use the retained F32
`weight_norm::check_pairs` implementation to create those exact values; label
it a legacy-format fixture, not an artifact emitted by an old running owner.
For a historical compatibility claim, also retain an artifact emitted by the
pinned previous owner in a separate CI fixture with its source version.

Keep the old request and patch bytes unchanged and compute the fixture's
manifest identity from that old representation. Install it only in the
temporary test store using the existing private-file helpers. Do not call
the current patch API to rewrite or migrate the old record.

Assertions:

1. `read_cohort` and `open_pinned` return the old ID, old target digest and
   exact candidate bytes; the stored manifest bytes and `-298` exponent remain
   unchanged.
2. `restore_with_state` with a fresh reverse-operation key restores the full
   original safetensors bytes and original SHA, records the old artifact as
   parent, and declares inference-only training.
3. The new reverse-operation budget records `-2148`, while the old artifact
   retains its exact old ID, bytes, budgets and metadata. Exactly one new
   artifact appears. Retrying that same reverse operation reuses it.
4. Corrupting one byte of the old candidate or changing an old manifest field
   without changing its ID makes read/restore fail before new publication.

This resolves a concrete compatibility gap: current tests roundtrip artifacts
created by the current owner but do not prove that the older budget
representation survives readback and reverse operations.

### 2. Cross-build same-key intent rejection preserves evidence

Create a normal retained intent at the interruption boundary in a temporary
store. Prepare a distinct prior implementation fingerprint and serialize the
same `Intent` schema with the unchanged request key and old request digest.
For the integration version, obtain that intent from the previous pinned
binary. For the focused unit version, explicitly label it an incompatible
implementation-intent fixture; do not claim historical binary execution.

Exercise both an intent-only fixture and a published/completed fixture. Before
the attempted retry, retain the exact intent, outcome if present, complete
artifact bytes, and the set of artifact IDs. Call the current owner with the
same request key and original request payload.

Assertions:

1. It returns the immutable-record conflict before staging or publication.
2. Intent and outcome bytes are identical to their pre-call snapshots.
3. The old candidate remains byte-identical and readable if it was already
   published; an intent-only fixture publishes no model.
4. The artifact-ID set and any owned staging directory contents do not change.
5. No test calls a new-key forward patch as a substitute for this refused
   retry. A separate reverse operation is tested only after verified readback
   of an already published artifact.

This checks the promised fail-closed migration boundary without weakening
journal identity, deleting old records, or interpreting a source upgrade as
permission to repeat a model operation.

## Remaining qualification

The project owner found a local Rust 1.96 installation and will record actual
arithmetic execution separately. Formatting, pinned Rust 1.95 compilation,
all required feature gates, cohort integration/subprocess tests, and native
owner qualification remain distinct checks. No root-owned source file was
edited by this reviewer.
