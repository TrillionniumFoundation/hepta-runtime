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

- At most 192 coordinates per output, eight outputs, 1536 selected elements,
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

The scope is a bounded linear rejection stage. Candidate construction, exact
represented-displacement checks, nonlinear behavior validation, independent
quality evaluation and rollback remain distinct responsibilities. Existing REA
session and artifact transaction owners continue to control publication and
recovery; this entry introduces no alternate adoption path.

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
