# Independent review of the teacher-capacity and binary64 certificates

The exact combined-halfspace certificate and the declared standard-binary64 extension pass independent recomputation. The audit uses the retained multiplier words and frozen feature/base arrays, reconstructs 114,639 sparse rational products, and recomputes every row error bound and all 2,765 comparison corrections. It performs no dot product, neural forward, QP query, gradient, DP or world generation.

The maximum per-continuation error is `2.685969535806878e-14`. The nonnegative weighted correction is `2.128529145045938e-7`. The corrected necessary radius has exact integer lower bound 291, far above the original radius `708199901541993/1125899906842624`. The optimizer's nonconvergence does not invalidate this certificate: every finite nonnegative dual vector gives a valid necessary halfspace condition.

## Mathematical scope

Let `g=C^T lambda` and `beta=lambda^T b`, with `lambda>=0`. A parameter vector in the original radius ball satisfying the teacher's closed action inequalities would require `beta<=R||g||`. If the variable continuation scores have errors bounded by their declared `E`, their weighted contribution is at most `sum lambda*(E_winner+E_other)`; fixed terminal scores contribute no parameter-dependent rounding term. A positive corrected beta whose square exceeds `R^2||g||^2` is therefore an exclusion certificate.

The error construction uses binary64 round-to-nearest with gradual underflow, 53 terms included once, at most 106 product/add error stages, and a separate final `q0+dot` addition. The final-addition expression correctly amplifies the existing dot error. The independent implementation obtains the square-root ceiling by ceiling division before integer square-root, then proves the upper-bound property. It does not import the producer's arithmetic helper.

This rules out the fixed teacher action system inside the original ball for that arithmetic class. It does not rule out all useful alternative policies, all policies meeting the pooled budgets, new architecture features, or larger-radius candidates. It supplies no new quality or generalization result.

## Actual source and current CPU path

The frozen `risk159_v1/policy.py` expression is `parent_q + delta @ phi`; the all-zero residual branch copies the original Q values. The evaluation loads residual parameters as little-endian binary64 with shape `(3,53)`. The source compiler and QP runner require binary64 feature/base arrays and finite values. The QP candidate did not pass its exact gate, so that QP run made zero actual decoder calls.

For C-contiguous `(3,53)` matrix and contiguous length-53 vector inputs, the tagged [NumPy 2.3.5 source](https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/matmul.c.src) selects `DOUBLE_gemv` and calls double CBLAS with ColMajor/Trans, `m=53`, `n=3`, `lda=53`, alpha 1 and beta 0. The [OpenBLAS 0.3.30 interface](https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/interface/gemv.c) selects the transposed GEMV entry.

In a fresh metadata-only process, the current installed NumPy 2.3.5 resolves to OpenBLAS 0.3.30, one thread, SkylakeX. The exact loaded NumPy and BLAS shared-library hashes are retained. The current `gotoblas` pointer equals the SkylakeX table; the slot at offset `0x398`, also identified in the pinned CBLAS disassembly, equals `dgemv_t_SKYLAKEX`. The NumPy dependency resolves to the same CBLAS symbol.

The [SkylakeX configuration](https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/KERNEL.SKYLAKEX) inherits the [Haswell GEMV configuration](https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/KERNEL.HASWELL), selecting [dgemv_t_4.c](https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/dgemv_t_4.c). At `m=53,n=3`, the source takes a 52-term block with the 4x2 and 4x1 helpers, followed by one remaining term. The inspected arithmetic is double multiplication/addition or double FMA; initial zero additions and multiplication by alpha 1 are exact under the stated finite, gradual-underflow assumptions. This supports the declared operation class. No arbitrary BLAS algorithm is inferred from the package name alone.

## Current observation and historical limits

The small x86-64 metadata helper reads MXCSR and the x87 control word without changing them. Before and after the fresh NumPy import it observes nearest-even rounding, FTZ off and DAZ off. It makes two explicit metadata calls and no model or dot invocation. `CURRENT_BACKEND_OBSERVATION.json` and `CURRENT_DISPATCH_OBSERVATION.json` bind this observation to current binaries.

The historical evaluation retained source and package versions, but did not retain floating-control states or these shared-library hashes at the invocation boundary. A fresh probe cannot reconstruct them. The QP itself executed no decoder. Accordingly, the review accepts the explicitly defined standard-binary64 theorem and records source/machine evidence supporting the current CPU path; it does not certify historical arbitrary-BLAS membership or claim a universal Core-to-machine theorem.

Future evidence can close that operational gap by retaining the precise dtype/shape/layout and resolved backend identities, checking current-thread rounding/underflow controls at the scientific invocation boundary, and preserving the complete fixed operation/error profile. Backend changes, altered dot algorithms or lower precision require their own bounds. Finite golden tests by themselves do not prove a uniform bound over the parameter ball.

## Files and cost

`review_fp64.py` is the independent exact audit. `inspect_backend.py`, `inspect_dispatch.py` and `fenv_probe.c` implement only current metadata observations. The compile command is `cc -shared -fPIC -O2 -Wall -Wextra -Werror fenv_probe.c -o /isolated/fenv_probe.so`. No installed library, production model, runtime ledger or other agent's file was changed.

The exact audit recorded 1.867678202 seconds of process CPU and 1.042378416 seconds of wall time. The metadata probes recorded their own process CPU/wall values; compiler and uninstrumented inspection cost is explicitly unmeasured. The qualification is not a claim of zero total compute. Source copies and disassembly used for inspection remain in the local `reference` directory; only their pins and canonical upstream URLs are published. No model, feature, score or multiplier bodies are included in the allowlist.
