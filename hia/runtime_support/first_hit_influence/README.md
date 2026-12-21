# Native first-hit influence kernel, development observation

This increment implements the two reduced influence solves as real HIA v8
assembly. It uses the existing Runtime finite binary64 arithmetic and an
unchanged Hepta native compiler route. It is an optional, bounded calculation
component. The caller retains its full-DP fallback and original end-to-end
candidate evaluation.

## Observed outcome

| Item | Actual result |
| --- | --- |
| Runtime source base | `90ec8c767ef1f25f0c33d91a25c52ff79490dd92` |
| Hepta source | `2d69147fba56a459417a461ac4fb9e2bdcd40bf3` |
| Native source | 40,406 bytes; 19 functions; 198 blocks; 687 instructions |
| Largest block parameter list | 9, within the unchanged compiler bound of 16 |
| Generated native image | 46,303 bytes |
| Native image SHA256 | `766f5a177d67cba285f7abdfa47a93a82da5e82f46a7c2d8e1a667f21c6a6603` |
| Positive functional cases | 34; every output byte equals the explicit sequential binary64 reference |
| Refusal controls | 13; every output buffer retains its original bytes |
| Full-DP dispatch controls | S=9 and actual arithmetic overflow both preserve the caller's fallback result; one call each |
| Exact mathematical post-analysis | All 34 observed cases satisfy exact rational forward-error bounds |
| Floating root duality | 11 of 34 cases have different rounded roots from the two accumulation orders |
| Exact-input rational discrepancy | 21 of 34 cases have a nonzero root rounding error |
| Qualification scope | Development native functional observation; no cold, trading, or whole-product qualification |

The source-only proof and actual native receipts are separate. Python authors
the assembly, bootstraps B0, owns processes, and computes independent references.
The tested triangular solves execute in the HIA-generated image. The native
child reports no forbidden compiler modules loaded during each invocation.

## Mathematical contract

For a finite increasing DAG and an already fixed first-hit cache, let S be the
ordered set of changed states. The caller supplies candidate K, local advantage
A, and initial first-hit mass b. The kernel computes

    delta[i] = A[i] + sum(K[i,j] * delta[j], j > i)
    omega = b (I - K)^(-1)
    root_backward = sum(b[i] * delta[i])
    root_forward  = sum(omega[i] * A[i])

K is strictly upper triangular, so the backward solve terminates without a
matrix inverse. The forward solve initializes omega=b and applies
`omega[j] += omega[i] * K[i,j]` in increasing i, then increasing j.
Delta uses decreasing i and increasing j. Both root sums use increasing i.
Every floating product and addition is a separate retained software operation;
there is no FMA or reassociation.

Both solves use the supplied candidate K. A two-state regression has
`K_candidate[0,1]=0.75`, `K_old[0,1]=0.25`, `A=(0.125,-0.25)` and
`b=(0.5,0.125)`. The real native candidate result is -0.0625. Substituting old
occupancy weights incorrectly produces 0. This example verifies a concrete
failure mode without asserting that the toy fixture is a trading model.

This increment does not construct the first-hit cache, infer the changed set
from weights, compute A from a checkpoint, or establish finite-DAG semantics
for a trading state machine. The existing exact derivation and original model
evaluation own those responsibilities. It does not modify a checkpoint,
accept/reject a candidate, or select a production worker.

## Existing arithmetic and actual compiler interface

The retained baseline is Runtime `hia/native/finite_binary64.hepta`, Git blob
`e34e9967b731151d5a50be6ef31691a52e1f59d1`, SHA256
`9c79fd920948720c56b1f4713c17c9eb6a23ab17338ffd6394a3795ef717313b`.
Functions f1 through f14 are retained byte for byte and AST for AST. The kernel
uses f1/f2/f3 for little-endian words, f4 for the finite check, f8 for addition,
and f13 for multiplication. The new entry f0 calls f15 through f18 for profile
checking, backward solve, forward solve, and roots.

These are integer implementations of finite binary64 operations. This work
does not add a primitive floating opcode or claim hardware floating execution.
The source author uses the real `Builder`, `compact_authoring_cfg`, public
verifier, and assembly renderer from the fixed Hepta source.

The actual compilation route is the fixed Hepta
`tools.qualify_hia_selfhost.build_seed` followed by three unchanged
`compile_stage` calls, and then `compile_stage` for the kernel. B0 uses the
existing Python direct emitter and GNU ld. B1/B2/B3 execute their predecessor
through the original child and are byte-identical: 627,659 bytes, SHA256
`cbaab3c5077d46bd1b7466e3b35571da473efc48147fa1e9893a0b321e718e91`.

The general public selfhost object-build route only admits scalar exports.
It is not used to pretend that this borrowed-buffer ABI is already a public
scalar component. The older Runtime Bellman build script has a different
hard-coded Hepta source pin and was not relabeled or used as though it matched
2d69147. No compiler, child, worker, memory limit, or OS policy was modified.

`SOURCE_DEPENDENCIES.json` pins 361 source files required or included in this
development export. The final build driver verifies their bytes before and
after building. This is explicitly not the complete cold-qualification source
closure. The original source-export preparation failed twice before B0 output:
one missing implementation-hash input, then the missing original pyproject
resource-location marker. Both failures remain recorded; fetching the exact
pinned sources resolved them without changing compiler behavior.

## Wire format and local fallback

All words are little-endian. The input has exactly 656 bytes:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | `HFHIT081` |
| 8 | 8 | Unsigned support size, 0 through 8 |
| 16 | 512 | 8 by 8 binary64 K, row-major with fixed stride 8 |
| 528 | 64 | Eight binary64 A slots |
| 592 | 64 | Eight binary64 b slots |

Only the first S rows/columns and vector entries are interpreted. The hosted
encoder zero-fills unused input storage. Active K must have a zero diagonal
and lower triangle; upper entries and b must be finite in [0,1]. A must be
finite. Negative zero is admitted as zero. Row-sum and total-mass conditions
belong to the caller's first-hit derivation; the kernel does not add a rounded
sum-based scientific gate.

The output is 152 bytes: unsigned S at offset 0, eight delta slots at 8,
eight omega slots at 72, root_backward at 136, root_forward at 144. Unused
result slots are positive zero. The workspace needs 152 bytes. The kernel
stages all computation in workspace and copies to output only after success.

| Core u32 return | Meaning |
| --- | --- |
| 152 | Complete result |
| `0xffffffff` | Malformed input size or magic |
| `0xfffffffd` | Insufficient output/workspace capacity |
| `0xfffffffc` | This optional support/finite-coefficient profile does not apply |
| `0xfffffffb` | A floating intermediate is nonfinite |

These return values are local component results. The hosted `solve_optional`
adapter invokes the caller's original full-DP function on profile refusal or
arithmetic refusal. It returns that result without transformation. S>8 remains
a valid input to the full algorithm; it is not a rejected model candidate.
The adapter has no acceptance or deployment policy. Process ownership and
image pinning remain the invoking owner's responsibilities.

## Rounding evidence and limits

The real native output matched every bit of the explicit Python sequential
binary64 computation in 34 bounded cases. That observation is not a proof that
all finite binary64 inputs agree, or that a Python run is a native run. Cases
cover S=0 through 8, dyadic and non-dyadic coefficients, cancellation, signed
zero, subnormal multiplication and addition, ties-to-even, and large finite
values. Thirteen controls cover malformed buffers, coefficient/profile
refusals, small buffers, and actual overflow. The original child keeps its
10 CPU-second, 256 MiB address-space, and 8 MiB stack limits; the solve uses
152-byte output/workspace buffers.

Exact rational mathematics gives `b delta = omega A`. Native floating
accumulation generally gives two nearby values. For example, `decimal_s3`
produced -0.05399786480867563 and -0.05399786480867564. No equality gate was
introduced. The observation's initial descriptive envelope is not a theorem
or an acceptance threshold.

`rounding_analysis.py` adds a rigorous post-observation bound for every case.
For a multiplication y=fl(x z), with exact input coefficient z and incoming
absolute error bound E_x, it uses

    E_y <= |z| E_x + |Fraction(y) - Fraction(x) Fraction(z)|.

For an addition, it adds both operand bounds and the exact local rounding
error. DAG order makes the delta/omega induction well founded. Applying the
same recurrence to both root sums yields E_left and E_right, so their
disagreement is at most E_left+E_right. Exact rational subtraction includes
underflow and cancellation; it does not assume normal floating numbers or a
relative-error bound. All 34 actual observed outputs satisfy the resulting
component-wise and root bounds. This post-analysis reuses captured input/output
hashes and does not rerun native execution or establish a new candidate gate.

## Reproduce through the real route

Use a source export or checkout of the exact Hepta commit above, including the
unchanged files in `SOURCE_DEPENDENCIES.json`. Use new output paths. For example:

```sh
python -B author_kernel.py --hepta /absolute/Hepta \
  --baseline /absolute/Runtime/hia/native/finite_binary64.hepta \
  --output /absolute/new/first_hit_influence.hepta

python -B development_build.py --hepta /absolute/Hepta \
  --source /absolute/new/first_hit_influence.hepta \
  --output /absolute/new/native_build

python -B observe_native.py --hepta /absolute/Hepta \
  --image /absolute/new/native_build/first_hit.image.bin \
  --image-sha256 766f5a177d67cba285f7abdfa47a93a82da5e82f46a7c2d8e1a667f21c6a6603 \
  --output /absolute/new/native_observation

python -B rounding_analysis.py \
  --observation /absolute/new/native_observation/OBSERVATION.json \
  --output /absolute/new/ROUNDING_BOUNDS.json
```

The current deliverable stops at a native solve and hosted optional dispatcher.
Remaining integration work is to bind the original model's first-hit cache,
candidate K/A/b construction, and original full-DP owner to that dispatcher;
then compare actual end-to-end quality and cost under the existing scientific
budgets and acceptance rules. No HCSN producer registration, original actor
qualification, global NDU acceptance, or production activation is implied by
this finite component observation.
