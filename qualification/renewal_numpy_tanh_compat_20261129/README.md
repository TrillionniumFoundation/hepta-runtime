# Frozen finite-f64 NumPy tanh cross-dispatch diagnostic

This standalone crate transcribes the finite-input table and Horner evaluation
from NumPy 2.3.5, commit `c3d60fc8393f3ca3306b8ce8b6453d43737e3d90`,
`numpy/_core/src/umath/loops_hyperbolic.dispatch.cpp.src`. The entire original
source and NumPy's BSD-3-Clause license are retained in `vendor/`. All 288 words
are checked against both original table layouts before execution. This change
does not modify HeptaRuntime's production kernel or the original graph evaluator.

## Fixed numerical mechanism

For each finite f64 input, remove its sign bit and retain the mask
`0x7ff8000000000000`. Subtract `0x3fc0000000000000`, clamp the signed result to
`[0, 0x0078000000000000]`, and shift right by 51 to obtain one of 16 intervals.
The original uses two signed-i32 lane clamps. The low 32-bit lane is always zero
after masking and subtraction, so this scalar signed-i64 clamp gives the same
index. Thresholds after interval zero are 0.1875, 0.25, 0.375, 0.5, 0.75, 1,
1.5, 2, 3, 4, 6, 8, 12, 16 and 24. In particular, input 20 remains in interval 14.

With the selected base `b` and coefficients `c0` through `c16`, compute
`y = abs(x) - b` and exactly 16 `mul_add` steps in the original Horner order.
Finally restore the sign bit with bitwise OR, including negative zero.
Interval 15 has base zero and only `c0 = 1`, so finite very large arguments
return the appropriately signed one without an overflowing nonzero product.
NaNs and infinities are rejected; this is not a general IEEE special-value port.

The ablation uses the identical table, interval, order and inputs, but explicitly
rounds each product before addition. A cancellation control verifies the compiled
unfused path: `(1 + 2^-27) * (1 - 2^-27) - 1` returns zero, while FMA returns
`-2^-54`. Round-to-nearest and gradual underflow are checked in both processes.

## One public experiment

The frozen 3,164 input words are copied byte-for-byte from the original public
diagnostic. A single NumPy vector call must reproduce the original NumPy output
SHA-256 before the native child executes. The NumPy version and extension bytes
must also match; the current dispatch must be in the predeclared AVX2/AVX512_SKX
family. A single native child then emits both fused
and unfused outputs for those same 3,164 words. The strict fused gate requires
zero unequal output words. The unfused comparison is reported without imposing
a result or selecting another algorithm after inspecting it.

This experiment does not recompute the old libc result, generate new inputs,
execute a checkpoint, evaluate a graph, or change a weight. It tests a public
primitive mechanism. Even zero mismatches do not prove equivalence over every
finite f64 word, identify the original checkpoint's hidden-state mismatch cause,
or change the original five-parent strict-parity result of zero out of five.
The separately frozen single-state checkpoint experiment is still needed.

The complete raw input, response, fused/unfused/reference words, interval indices,
mode values, source identity and cost report are retained on success or failure.
Each observed timeout prefix is saved separately before cleanup. A later timeout
with no new observation cannot turn an earlier received prefix into empty output.
The response uses a 20-byte header (magic, count, before/after MXCSR) and 32 bytes
per input. At 4,096 inputs its inclusive bound is 131,092 bytes. At the fixed
3,164 inputs it is 101,268 bytes. A rejected/partial native child leaves its
completed primitive count unknown rather than claiming zero work.

Six separate public controls cover interval sides, signed zero and finite extrema,
nonfinite rejection, unfused cancellation, malformed frames, and maximum frame
extent. They are not checkpoint evidence. Build/setup/control costs are reported
separately from the one diagnostic's cumulative driver and waited child CPU.
Two Python controls verify timeout-prefix retention without spawning a process or
evaluating a unary primitive; they do not rerun the numerical experiment.
The final serialization and process-exit tail remain unobserved by that driver.

## Preserved first attempt and separate cross-dispatch protocol

The first frozen protocol required AVX512_SKX. Its CI runner selected AVX2 while
the full NumPy extension and Python executable hashes matched the historical
reference. It rejected that environment before any NumPy vector or native child
call. Six Rust controls and two prefix controls passed. The whole original log,
unchanged original protocol, log-derived result and evidence are retained under
`evidence/first_dispatch_rejection_20261129`; the first qualification remains failed.

Before any new numerical observation, this separate protocol permits only AVX2
or AVX512_SKX. In the pinned upstream source, both use the same `simd_tanh_f64`
body under native FMA. Their four- and eight-lane vectors both select `lut16x18`;
the four-lane two-table lookups and eight-lane lookups implement the same index
0 through 15. All subsequent operations are lane-local with the same 16 FMAs
and no reduction. This is a source-level reason to test portability, not an
attestation of the compiled NumPy dispatch's instruction closure.

The full historical reference-output hash and strict zero unequal fused-word
gate are unchanged. No input, coefficient, candidate or result threshold is
selected from a numerical outcome. A same-dispatch match is reported separately;
a cross-dispatch pass cannot upgrade the failed original environment requirement.

## Reproducible invocation

The dedicated push-only workflow pins Rust 1.95.0, freezes the source before the
diagnostic, checks formatting, rebuilds the unchanged native source, reruns only
the compiled noncontraction control on the new runner, and installs the fixed
NumPy wheel in a clean venv. The other original controls and original Clippy
result retain their exact original source identity and are not rerun. The
standalone crate has no dependencies
and does not compile or alter the production Runtime crate. The new public CI
experiment is independent of the blocked private h controller. No private model,
host inventory, cloud allocation or authorization material is used here.
