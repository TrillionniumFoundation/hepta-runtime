# Native bounded Renewal Q147 projection

This separate Rust crate ports the frozen Python V3 solver's mathematical problem.
The Python original at hepta-private-ci commit
231a335b0eb58c0df85537e30b7027eb024faaa8 passed the original five-parent,
160-GEN-graph policy gates. Those Python results do not qualify this Rust port.

## Numerical problem and independent acceptance

Minimize one half the squared displacement subject to the original A x >= b.
Cold-start at zero. Select the largest norm-normalized violated row, keep a dual
working set, solve its projection with SVD, and remove the first dual blocking
row while preserving the pending multiplier. Global scans reconstruct the point
from the complete dual vector. An exact dyadic-rational dependence proof is
required before treating a near-zero projected direction as zero.

The raw violation tolerance is 1e-10 and the gap tolerance is
1e-9 times (1 + primal), as in V3. The 512-scan, 2048-pivot, 2048-SVD,
147-active-row, 16-exact-support and 4096-rational-bit limits are unchanged.
This port additionally bounds each nalgebra SVD at 4096 internal iterations;
that extra numerical refusal cannot establish infeasibility.
Each explicit rational result is checked, including inputs and pivot divisions.
Library-internal bigint temporaries need external memory and CPU limits.

Numerical success is not exact optimality or policy acceptance. The original
target, protected path, matrix/RHS bytes, original parameter ball, actual
serialized argmax, exact graph values and quality gates must still be checked.
No input is a neural model, and no live weight is modified by this crate.

## Offline worker

The binary accepts row-major little-endian F64 matrix/RHS files, their exact
dimensions and SHA-256 values, and a create-only output path:

    hepta-renewal-q147-active A.f64 b.f64 new-output.json ROWS COLS A_SHA B_SHA

Dimensions are capped at 200000 rows and 147 columns. Files must have exact
lengths and hashes; all numbers must be finite and all row norms positive.
The output records a displacement, full nonnegative multiplier vector,
attempted-work counters, finite-only traces and any refusal. It grants no
permission to change a model. Input paths, arrays and results must stay in a
private owned experiment directory.

The cooperative 120-second wall deadline includes input reading and output
serialization. A calling process owner must enforce CPU, address-space,
output-transfer and whole-phase limits independently. Output sync/write time
and force-killed prefixes remain the owner's charge. The Rust scalar reduction
and nalgebra SVD are not expected to be bit-identical to NumPy/BLAS; no candidate
may replace the five sealed fresh-confirmation arms.

## Qualification plan

First: independently constructed KKT witnesses, a separate small primal
active-subset oracle, deletion/dependence, near-dependence refusal, exact-bit
caps, finite failure JSON and budget interruption controls.
Next, only after source review and controls: a separately frozen comparison on
the already-used V3 halfspaces. The same policy checker must evaluate any new
Rust candidate. New numerical work is charged; no automatic repeat or selection
from multiple Rust implementations is allowed on the confirmation cohort.

The implementation is a port of a conventional dual active-set method, not a
new optimization algorithm. The original derivation and primary provenance are
in the frozen Python THEORY.md; the algorithm does no neural backpropagation
or neural-loss gradient, but it does supervised numerical optimization.
