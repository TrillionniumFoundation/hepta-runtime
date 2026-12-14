# Native HIA binary64 solver for the r17 dual system

This example moves the seven-dimensional linear solve used by the existing
[r17 readout experiment](https://github.com/TrillionniumFoundation/hepta-runtime/tree/4b99b4b95321a04a732a85d3c57dad3e1983f6e8/examples/wsp17_generate)
into actual HIA machine code. The numeric algorithm is a square-root-free
LDLᵀ factorization followed by forward, diagonal and backward substitution.
The complete factorization and substitution, including every binary64 add,
subtract, multiply, divide and compare, execute in HIA. The Python scripts
generate source, invoke the existing compiler and independently test the image.
The Rust adapter only packs and unpacks bytes and calls that image.

The original source is the `solve` function in
`examples/wsp17_generate/src/fit.rs` at commit
`4b99b4b9` (r17). It uses hardware-F64 Cholesky. That method and LDLᵀ solve the
same strictly positive definite system in real arithmetic; their rounding
sequences differ. **This is not a bitwise Cholesky replacement.** This example
does not change that research branch, the running HeptaRuntime registry,
training, private checkpoints or deployed model pointers.

## Why software binary64 is explicit

The pinned Hepta Core v8 language has bounded integers, booleans and byte
buffers; it has no primitive F64 or square-root instruction. The existing
`native/finite_binary64.hepta` from Runtime commit
`87febf705036cfe8d3d5d92563ff5b1f0da57816` already implements finite binary64
arithmetic using HIA integer operations. This example imports its dependency
closure without changing the original function ASTs, apart from a reversible
function-name mapping. `upstream/provenance.json` pins the original bytes, and
the build receipt records and verifies that exact AST relation.

Every emitted function has a `wsp18_` namespace prefix, with a second inverse
AST check. This lets the object link beside the existing r17 HIA objects,
whose short `f0`-style symbol names would otherwise collide.

LDLᵀ avoids inventing a square-root implementation. The runtime image has no
Python, Rust arithmetic, hardware floating-point callback, BLAS, LLVM codegen,
C codegen or external assembler fallback. The existing Python HIA compiler
emits x86-64 instructions directly. Shared-library linkage uses an external
linker, whose identity remains in the full local build receipt. The compiler
is not self-hosted in this example, and no formal whole-language refinement
proof is claimed.

## Mathematical scope

For the fixed r17 dual problem, the operator receives a symmetric Gram matrix
`G` with seven rows, a residual vector `d` and an explicit positive shift `ρ`.
It solves

```text
(G + ρ I) a = d.
```

For each lower-triangular entry and diagonal pivot it computes

```text
L[i,j] = (G[i,j] - sum(k<j) L[i,k] D[k] L[j,k]) / D[j]
D[i]   = G[i,i] + ρ - sum(k<i) L[i,k]² D[k]
```

The diagonal of `L` is one. A nonpositive pivot or any nonfinite intermediate
causes refusal before any output byte is written. The solve then performs
`L y = d`, `D z = y`, `Lᵀ a = z`.

The seven-by-seven system is the actual dimension of r17's mean-contrast dual;
it is not a replacement full-network architecture. Host code still constructs
features and Gram matrices, chooses smoothing, searches for a radius
multiplier, reconstructs the 768-coordinate update, rounds stored F32 factors,
checks the actual update budget, runs the model, evaluates held-out evidence
and applies or reverses candidate edits. Solving one frozen positive quadratic
does not prove a globally optimal NDU policy or an improvement in trading value.

## Byte and error contract

The exported entry uses the existing HIA borrowed-buffer ABI. The caller
provides live, initialized, disjoint buffers for one synchronous call.

| Buffer | Exact extent | Contents |
| --- | ---: | --- |
| Input | 456 bytes | 49 little-endian F64 Gram entries, seven F64 residuals, one F64 positive shift |
| Output | 56 bytes | Seven little-endian F64 solution values, written only after complete success |
| Scratch | 560 bytes | Private factorization and solve workspace; initial contents are ignored |

The source input is never written. On success the low status is 56. The exact
status `0xffffffff` means invalid extent, nonfinite input, nonpositive shift
or asymmetric matrix; `0xfffffffe` means a nonpositive factorization pivot;
`0xfffffffc` means nonfinite arithmetic. Higher ABI status bits belong to the
compiler's borrowed-buffer checks and must also be rejected. Output remains
unchanged on refusal. Scratch may contain partial work after a later numeric
refusal and must not be interpreted as a result.

The symmetry check compares binary64 numeric values, allowing both signs of
zero. No tolerance silently accepts a different matrix. Positive pivots and
finite results alone do not certify a small residual for every ill-conditioned
matrix. A caller must independently verify its numerical and downstream action
criteria before adopting a proposal. This primitive grants no adoption
authority and writes no model artifact.

## Reproduce

Use Linux x86-64 GNU, Python with NumPy, a C linker, Rust 1.95.0 and a clean
Hepta checkout at `4eb5d1242f49745f5bceb2134e2db5f189952478`.

```sh
python3 -B build.py /absolute/pinned/Hepta --out target/run1
python3 -B qualify.py --target target/run1 --rustc /absolute/rust-1.95.0/bin/rustc
```

`build.py` verifies its compiler commit and selected source tree, retained
upstream hashes, generated source bytes, HIA admission and emitted artifact
hashes. It emits a shared image for independent Python checks and an object
for a statically linked Rust FFI check. Use a fresh output path for each build;
the underlying compiler refuses to overwrite an existing artifact. The build
receipt is not a runtime execution result.

`qualify.py` executes the actual shared image. It also compiles an adaptation
of the original r17 Cholesky reference and the HIA adapter into one Rust test
driver. The adaptation changes error handling to avoid an external crate,
while retaining the original arithmetic operations and their order.
The HIA object is linked without compiling the numeric solver from Rust. The
test compares the Rust-hosted HIA result byte for byte with direct HIA calls
and independently compares solution residuals with Rust Cholesky and NumPy LU.

The checked-in acceptance criteria precede the qualification run in the
test source; this engineering run is not a scientific preregistration or a
fresh holdout. Its generated matrices are numerical qualification inputs,
not private model weights or new task observations.

## Observed qualification

The retained `evidence/qualification.json` records:

- 75,080 bitwise comparisons of the imported add, subtract, multiply, divide
  and compare functions against independent host hardware arithmetic. Inputs
  include signed zero, subnormals, every finite exponent class and seeded
  random bit patterns. Canonical quiet NaN is checked for finite zero divided
  by zero; arbitrary nonfinite input propagation is outside the helper scope.
- 62 matrix problems: centered rank-six Grams matching the r17 structure,
  scales from `1e-250` to `1e250`, condition numbers up to approximately
  `1e10`, a zero Gram and a diagonal subnormal problem. HIA, Rust Cholesky and
  NumPy LU each meet a normalized infinity-norm backward-error bound of
  `2e-13`. Forward comparisons use a separately reported condition-dependent
  bound; no exact parameter or near-tie action equivalence is inferred.
- Identical result bytes for two different scratch initializations, and for
  direct shared-library calls versus the statically linked Rust adapter.
- 182 explicit refusals, including every input position containing NaN or
  infinity, extent errors, asymmetry, zero or negative pivots, and intermediate
  or solution overflow. Every refusal preserves the output bytes.

The final recorded numerical qualification took approximately 0.63 seconds on
the observed local host, including reference compilation. This is not a benchmark
of direct editing against training, a cloud/GPU execution claim or an
energy-efficiency result. Earlier authoring/environment failures are retained
in `evidence/attempts.json`; they are not counted as passing runs.

## Integration boundary

`adapter.rs::solve` exposes the same matrix/vector/shift shape as r17. A
reviewed integration can replace that internal solve and link `solver.o`,
while preserving all original selection, F32 norm, original-incumbent,
evaluation and inverse-byte checks. Numerical acceptance must be repeated
on the actual frozen r17 packets before claiming equivalent decisions.
This example has not received the private r17 activation packet. The separate
fit53 integration below exercises a real trained synthetic-task checkpoint;
it does not establish r17 ModernBERT packet or decision equivalence.

## Actual fit53 checkpoint integration

`checkpoint_integration.py` binds the previously reconstructed fit53 A model,
its original TRAIN_PUBLICS artifact, the `fresh_law_audit` program and its
source-pinned protocol. It uses exactly the first public schedule and the first
seven wait-legal states in the original complete-state enumeration. There is
no search over states, checkpoints, shifts or candidate quality.

For those states it constructs the actual hidden-feature matrix `H` of shape
`7 × 49`, the anchored wait residual `d = target[:,0] - H theta_A[0]`, and
`G = H Hᵀ`. The positive shift is fixed at `0.001`. The compiled HIA image
solves the resulting 456-byte packet. Host code reconstructs `delta = Hᵀ a`
and changes precisely the 49 binary64 words in continuation output row zero.
Both HIA-derived and NumPy-derived candidates are serialized, reloaded and
executed by the complete source-bound `NumpyPolicy`, including representation.

In exact arithmetic the reconstructed vector is the unique minimizer of
`0.5 ||H delta - d||² + 0.5 ρ ||delta||²`: multiplying the dual equation by
`Hᵀ` gives `(HᵀH + ρI) delta = Hᵀd`, and the positive shift makes the
49-dimensional Hessian positive definite. This statement concerns the fixed
quadratic with the stated features and targets. It supplies no task-utility
guarantee; finite-precision gates and actual forward checks remain necessary.

The retained `evidence/checkpoint_integration.json` records the single fixed
functional run:

| Check | Observed result |
| --- | ---: |
| Full states evaluated in the first original TRAIN world | 210 |
| Input system condition number | 17,968.85 |
| HIA normalized backward error | `3.69e-17` |
| HIA versus NumPy dual relative infinity-norm error | `2.27e-13` |
| Maximum absolute difference in candidate head parameters | `7.56e-14` |
| Maximum full-model forward difference across all states | `4.87e-14` |
| HIA versus NumPy action disagreements | 0 of 210 |
| Actual changed parameter words, all in row zero | 49 |
| Unchanged channels' maximum forward difference | 0 |
| Candidate head bytes preserved through JSON round trip | Yes |
| Original compressed checkpoint and in-memory artifact unchanged | Yes |

The HIA-derived candidate takes a different action from original A in 23
states. This is a functional observation with **no utility or improvement
interpretation**. The HIA and NumPy candidate artifact hashes differ because
their parameter rounding differs, despite agreeing on all 210 actions in
this fixed case. None of this makes a claim about near ties on other inputs.

The test also writes a candidate into an isolated local scratch artifact,
deliberately rejects it, restores the original decompressed parent bytes and
verifies exact byte equality and SHA-256. This is a host-side restoration
drill. It does not exercise Runtime adoption APIs, crash consistency, a
production pointer or a production rollback.

Reproduce with authorized access to the source-pinned private audit fixtures:

```sh
python3 -B checkpoint_integration.py \
  --audit-root /absolute/neuron_math_audit \
  --target target/run1 \
  --private-out /absolute/outside-this-repository/fresh-integration-run
```

The output directory must not exist and must be outside this git repository.
Private packets and candidate models remain there. Only aggregate errors,
scope statements and cryptographic identities enter the checked-in report.
The checkpoint is a trained finite synthetic HCSN research model, not the
currently running pocket4 HeptaTrader checkpoint. This small integration
does not compare editing against training, estimate task quality, demonstrate
an autonomous editor, or close the live provider/access blockers.
