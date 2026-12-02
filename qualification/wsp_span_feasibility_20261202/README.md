# Exact protected weight-edit preflight

This directory contains a standalone runner for the same arithmetic module used
by the Runtime. It imports `src/mcp/weight_span.rs` directly. Its tests use
self-contained synthetic coefficients and temporary synthetic safetensors files.

The MCP entry is `weight_artifact_span_preflight`. The existing source-bound
research example also accepts `exact_f64_span_preflight` and
`artifact_span_preflight`.

## Mathematical contract

The caller supplies finite binary64 matrices `C`, `K`, and `R`, with a parameter
displacement matrix `D` arranged as feature coordinates by outputs:

```
C D = 0
K D = R
||D||_F <= radius
```

Coefficients are interpreted as exact dyadic rationals. Rows are scaled to
integers without changing their equations. Fixed-column Bareiss elimination uses
checked exact division by the preceding pivot. It supports row swaps and skipped
zero columns, and scales every remaining row, including a row whose current pivot
coefficient is zero. It does not apply a floating numerical-rank threshold.

| Result | Interpretation |
| --- | --- |
| `EXACT_INCONSISTENT` | A reduced row has zero coefficients and a nonzero target. No real displacement satisfies the complete equations. |
| `LOWER_BOUND_EXCEEDS_RADIUS` | The equations are consistent over the reals, but a necessary exact Frobenius-norm bound exceeds the represented radius. |
| `NOT_EXCLUDED` | This gate did not reject the request. It does not prove a feasible displacement inside the radius or accept a candidate. |

For each reduced equation `a D = b`, Cauchy–Schwarz implies
`||D||_F^2 >= ||b||_2^2 / ||a||_2^2`. The largest such bound is compared with the
squared represented radius by integer arithmetic. This is a necessary bound,
not a minimum-norm optimization. The radius is joint across outputs. There is
no rank constraint on `D`, so rejection also excludes lower-rank displacements
under these equations; survival does not certify a low-rank solution.

Malformed requests, exceeded resource limits, failed source admission and parser
failures remain errors. They are never converted into mathematical infeasibility
or a successful preflight.

## Source binding

The MCP request has these fields:

- `source`: the existing `LinearSource` confined-path or verified-artifact shape.
- `parameter_element_indices`: exactly `columns * outputs` distinct tensor
  indices, ordered as `D[coordinate, output]`.
- `expected_parameter_bytes_sha256`: the selected original F64 or F32 bytes in
  that declared order.
- `expected_implementation_sha256`: an optional pin for the explicitly listed
  source bundle. This is not a complete executable/dependency identity.
- `preflight`: the exact matrix request, including complete-parent identity,
  declared feature-generator identity, dimensions, matrix byte strings and their
  independent hashes, and the displacement radius.

Path admission reuses the existing controller roots and descriptor-relative
symlink refusal. Runtime-state files require the existing artifact ID route.
The file descriptor stays open through tensor inspection, whole-file hashing,
tensor capture and metadata recheck. Selected finite tensor elements are checked
against their independently supplied byte hash. Stale parents and mismatching
selected bytes are refused, including coordinate reordering that changes those
bytes. The full declared index order also contributes to the request identity.

The arithmetic-only entry cannot verify an external checkpoint. The MCP wrapper
verifies the actual complete parent and selected original bytes, but neither
entry executes the feature generator or proves that supplied matrices describe
the chosen network coordinates' nonlinear behavior. These limits are explicit
response fields. The result is not an authorization token or deployment gate.

## Resource bounds

- At most 256 coordinates per output, eight outputs, 2048 selected elements,
  and 256 protected plus edit rows.
- At most 8192 reduced integer bits, 16385 transient numerator bits,
  8,000,000 accounted arithmetic operations, and a 64 KiB core response.
- A 2 MiB MCP request, a 2 GiB source file, a 4 MiB selected tensor and a
  128 KiB envelope response.
- One nonqueued arithmetic worker. The permit remains inside the blocking worker
  after caller cancellation. The arithmetic has a 15-second cooperative deadline
  inside a 60-second read/compute bound; this is not instruction-level preemption.

The existing artifact owner retains its own edit-publication limits. A surviving
preflight does not enlarge those limits. A larger coordinate system must not be
silently truncated and described as equivalent to its original constraints.

## Synthetic regression coverage

The arithmetic tests distinguish full-rank preservation, a rank-deficient
protected span, an incompatible target, a genuinely tiny nonzero direction,
subnormal coefficients, a joint multioutput radius and an exact radius boundary.
They include a nonmonotone-pivot counterexample where partial-row scaling would
incorrectly reject a feasible system, plus its protection-row permutation.

The adapter tests exercise actual temporary-file admission for F32 and F64,
selected-byte ordering, stale parents, outside-root paths and symlinks. A retained
candidate test reuses the existing artifact owner and verifies its canonical
inverse and the unchanged original file. The registry test checks the actual MCP
macro-generated closed request schema.

The read-only preflight remains a bounded linear rejection stage. A separate
represented-candidate verifier and session composition are described below.
Candidate construction, nonlinear behavior validation and independent quality
evaluation remain distinct responsibilities. Existing REA session and artifact
transaction owners continue to control publication and recovery; neither entry
introduces an alternate adoption path.

## Represented candidate verification

The standalone runner accepts `--represented-candidate` with a `CandidateParams`
JSON object. It contains `constraints` in the original `SpanParams` shape and
before/after finite F64 little-endian byte strings with independent SHA-256 pins.
Both operands use `D[coordinate,output]` order. The verifier converts operands to
integers before subtracting, so even two exactly widened F32 operands such as
`before=2^100` and `after=1` cannot lose the unit term to a rounded F64 subtraction.

The same bounded call checks the existential preflight, each equation `C D=0`
and `K D=R`, and the joint exact Frobenius radius. It returns distinct represented
protection, target and radius failures, or
`REPRESENTED_LINEAR_CONSTRAINTS_SATISFIED`. A candidate that passes must also have
`NOT_EXCLUDED` from the preflight. The reverse implication is false: another
candidate might satisfy the constraints while this particular candidate does not.
The arithmetic-only entry does not authenticate a file or accept an edit.

Synthetic regressions include protection-breaking candidates in feasible systems,
F32 rounding that breaks an ideal target, the large F32 operand example above,
subnormal defects, floating-difference overflow, and coordinate-major multioutput
layout. A 256-coordinate control touches the last coordinate to detect truncation.

## Compose with an existing REA session

`rea_model_session_weight` adds three variants to its existing F32 profile. The
caller still selects an existing owned session, complete parent SHA, a full stored
F32 `[outputs,columns]` weight tensor and a separate read-only F32 bias tensor.
The matrix has at most 256 columns and eight outputs. The original 1024 edited
element limit, 64 guard input rows, 1 MiB request, owner fence and 420-second total
response cutoff remain in force. An F64 tensor returns
`UNSUPPORTED_F64_SESSION_TRANSACTION`; no implicit conversion or coordinate
truncation is performed.

| Variant | Required input | Result |
| --- | --- | --- |
| `f32_span_prepare` | `request` containing the existing `guard`, `protected_inputs`, `target_increments`, and declared `feature_generator_sha256` | Authenticates actual parent, matrix, edited old bytes and stored bias; reports exact candidate qualification and the original journal ID without a forward, journal or candidate publication. |
| `f32_span_roundtrip` | Identical `request` and `expected_journal_id` from preparation | Reauthenticates and rechecks the represented candidate, then uses the existing fixed-row guard and canonical inverse for both passing and failing behavioral outcomes. An unqualified span candidate never reaches publication. |
| `f32_span_recover` | Original `journal_id`, `expected_candidate_sha256`, optional `candidate_artifact_id`, and original `span_contract_sha256` | Uses the saved original intent and inverse with the same session authority, without opening the old source, rerunning the span solver or replaying its forward. |

`protected_inputs` are full input rows C. K is exactly `guard.inputs`; both are
F32 and widened losslessly for exact arithmetic. `target_increments` is the F64
matrix R with one value per guard row/output. All unedited coordinates have zero
displacement. The original prepare path independently authenticates every edited
old operand and the complete parent and matrix payload before the proof is
reported as source-bound. The original transaction rechecks those bindings before
publication and preserves every unedited byte.

A server-derived contract hash covers the complete guard, C, R, declared upstream
generator pin, original server authority and an explicitly listed implementation
source bundle. The hash becomes part of the server-created authority serialized
in the existing journal. Changing a protected feature, target, generator pin,
parent, owner or guard cannot reuse the prepared identity. The hash is an identity
pin, not a new authorization token. Recovery verifies it against the saved intent.

This is an exact real-linear constraint for represented parameters. It does not
prove identical F32 accumulation, nonlinear preservation, upstream feature
provenance, independent holdout quality or whole-model improvement. The original
fixed-row behavioral guard remains separate. A byte-identical candidate can pass
zero-displacement constraints but cannot claim strict gain. Passing candidates
are still reversed; these operations do not adopt a model or modify a live pointer.

The session regression uses real temporary safetensors and the actual retained
owner. It covers passing and failing behavioral guards, conflicting protection,
feasible-but-wrong candidates, rounded targets, stale old bytes, changed contract
identity, a byte-identical no-gain control, explicit F64 refusal, and original-intent
recovery after the source file has been removed. Stateful session tests require
process isolation as specified by the repository's nextest workflow.

## Local reproduction

```sh
cargo +1.95.0 test --manifest-path qualification/wsp_span_feasibility_20261202/Cargo.toml --locked
cargo +1.95.0 clippy --manifest-path qualification/wsp_span_feasibility_20261202/Cargo.toml --locked --all-targets -- -D warnings
cargo +1.95.0 test --locked --no-default-features --lib weight_span -- --test-threads=1
cargo +1.95.0 test --locked --no-default-features --lib registered_tool_schemas_have_object_roots_and_all_model_session_routes
CARGO_INCREMENTAL=0 cargo +1.95.0 clippy --locked --no-default-features --lib --example weight-source-bound-research -- -D warnings
CARGO_INCREMENTAL=0 cargo +1.95.0 build --locked --no-default-features --features remote-fs --bin hepta-runtime
```

The CLI's manifest requires `remote-fs`, while the library and source-bound
example support the no-default-features profile. The repository-wide release
gates remain separate from these focused synthetic checks.
