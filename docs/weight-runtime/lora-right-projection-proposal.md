# LoRA right-subspace projection proposals

`mcp::weight_lora_project::project` supplies a bounded Rust proposal primitive for
removing a caller-frozen input subspace from one F32 LoRA A factor. It adds no
dependencies, MCP tool registration, checkpoint mutation, or model activation.
The research driver uses the same source file; it emits explicit `false` values
for admission, authenticated checkpoint identity, whole-model quality, effective
update-budget verification, atomic artifact publication, and production eligibility.

## Mathematical scope

For a LoRA update `s B A`, let A have shape `[r, d]`, B have shape `[m, r]`, and P
have shape `[d, k]` with orthonormal columns. The operation is:

```text
A_new = A - (A P) P^T
```

In exact arithmetic, `A_new P = 0`. For inputs in the span of P, this removes the
adapter contribution and restores the contribution of the frozen base linear
layer. For inputs orthogonal to P, the adapter contribution is unchanged. This
does not preserve the previous adapted output on the removed subspace, and it
does not establish improved language, trading, reasoning, or NDU performance.
Useful target signal overlapping that subspace can also be removed.

The owner must keep B, scale, bias, and all unrelated parameters unchanged. The
factor shape and LoRA rank parameter remain fixed; the algebraic rank may fall.
Choosing P is an external research decision that must be frozen before held-out
evaluation. This primitive does not compute activations, select a basis, consult
labels, or make a claim about whether P represents a general capability.

With orthogonality error `G = P^T P - I` and F32 lowering error E, the ideal
post-lowering residual is `-A P G + E P`, subject to arithmetic error in the
computations themselves. The implementation therefore reports a post-F32
protected-component norm instead of claiming exact zero. The effective model
change is `s B (A_new - A)`. The reported A-space norm cannot substitute for its
norm, spectral behavior, output change, or downstream value budget.

## API and numerical contract

```rust
pub fn project(
    a: &[Vec<f32>],
    protected_basis: &[Vec<f64>],
) -> Result<ProjectionProposal, ProjectionError>;
```

Rows are stored explicitly. A is `[r, d]`; P is `[d, k]`, not `[k, d]`. A basis
with zero columns is represented by `d` empty rows and returns a numeric no-op.
Source F32 words are preserved when the computed correction is exactly zero,
including negative zero and subnormal values. All changed values are returned
with their exact original and replacement F32 words and row-major indices.

Bounds are fixed in the module: `1 <= r <= 64`, `1 <= d <= 4096`,
`0 <= k <= min(64, d)`, at most 65,536 factor elements, at most 16,777,216 matrix
multiply/add pairs, and a 30-second compute deadline. The work count is
`d k (k+1)/2 + 3 r d k`; it covers the orthogonality Gram check, `A P`, correction,
and post-F32 residual matrix passes. It excludes scalar norm and input-validation
work. The caller must run this synchronous CPU operation in its bounded worker.

Dimensions, rectangular shapes, finite values, numerical work, and deadline are
checked. The maximum absolute entry of `P^T P - I` must not exceed `1e-10` in the
ordered F64 computation. Matrix arithmetic uses ordered multiply then add, with
no BLAS or explicit fused multiply-add contract. A is promoted from F32, the
projection uses F64, and each result is lowered once to F32. An F32 overflow is a
rejection, not saturation. No partial proposal is returned on rejection.

## Research driver

`examples/weight-lora-project-research.rs` accepts one JSON request on stdin:

```json
{"a_f32":[[1.0,2.0]],"protected_basis_f64":[[0.6],[0.8]]}
```

Unknown fields and requests over 8 MiB are rejected. The JSON response contains
the projected factor, exact little-endian word replacements, shape, protected
rank, numerical diagnostics, and SHA256 values for the raw request, provided A,
provided P, projected A, and the included implementation source. These digests
bind the supplied arrays. They do not authenticate any checkpoint from which a
caller says those arrays originated.

## Checkpoint application remains an owner operation

The existing `weight_artifact_patch` interface accepts at most 1024 coordinate
replacements in one request. `fits_existing_single_patch_coordinate_count`
reports only whether a nonempty proposal fits that count. It does not establish
artifact format support, complete tensor coverage, checkpoint authentication,
budgets, or model quality. An empty proposal needs no patch. Independent calls
for pieces of a larger tensor do not provide atomic whole-tensor admission.

The current research inputs require the following dimensional handling:

| Factor | A shape | B shape | Maximum A words | Count-only applicability |
| --- | --- | --- | ---: | --- |
| PRICE scorer.1 | 2 x 768 | 4 x 2 | 1536 | Can exceed the existing one-request limit |
| PRICE scorer.3 | 1 x 768 | 1 x 1 | 768 | Fits only the coordinate count gate |
| ACT | 1 x 64 | 2 x 1 | 64 | Fits only the coordinate count gate |

The first B acts only on the existing four output rows; these factors are not
three independently trained task adapters. Bias is outside the operation.
Actual factor provenance and the frozen basis must accompany each experiment.

Before an artifact owner could admit a generated proposal, it must bind the
complete parent checkpoint, tensor identity, graph and route, evaluator source,
data split, basis source, expected F32 words, candidate bytes, and inverse bytes.
It must evaluate the serialized candidate with B and scale included in the
effective update budget, and run target, retention, and anti-control checks.
Failed checks must leave the parent active and preserve verified restoration
evidence. No such admission occurs in this primitive or its research driver.

## Completed focused qualification

The new module, its sibling tests, and the driver were compiled with Rust 1.95.0.
Twelve tests passed, covering exact coordinate removal, a hand-computed rotated
basis, unchanged orthogonal inputs, signed-zero/subnormal preservation, complete
subspace removal, sign/permutation invariance, invalid shapes/bases/nonfinite
inputs, F32 overflow, work/deadline limits, 1536-word applicability, and exact
reverse reconstruction. Core, tests, and driver passed Clippy with `-D warnings`.
A JSON smoke invocation succeeded and reported `admitted: false`.

The driver reused existing dependency artifacts read-only. This was focused
source qualification, not a new full Runtime build, complete CI run,
checkpoint-quality evaluation, or deployment. The source audit covered PR 413
at `6a1ac9fd9d050e8a73f863c4736cb412b1d3e044`; the proposed integration targets
main at `0d6496483b0119bc8a55ee08779ac4e4d4ec0366` with only the new module
registration added to main's existing module list. Passing the standalone
source gate does not establish that the complete main tree passes Cargo or CI.
Those are separate integration gates. Independent numerical and checkpoint
lifecycle results belong in their own receipts and must not be inferred from
these arithmetic tests.
