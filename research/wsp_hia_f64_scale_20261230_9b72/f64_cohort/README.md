# Exact binary64 budgets for immutable model cohorts

This change closes the storage/norm mismatch between the single-tensor F64
artifact API and the multi-tensor cohort API. One source-bound candidate can
now contain F64/F32/F16/BF16 edits under exact per-member and joint L2 limits.
The original 32-member and 1024-total-element limits remain enforced.

The dependency-free numerical core represents each finite F64 value as an
integer multiple of 2^-1074. All differences, squares and sums use 66 u64 limbs;
the maximum admitted sum requires 4208 bits, within the available 4224 bits.
The radius square is exact in the same units. This preserves one-ULP changes,
minimum subnormals, signed zeros and small contributions next to huge ones.
No floating-point norm decides admission.

The existing immutable owner still publishes all model and reverse-patch bytes
together, verifies the entire result, and leaves the parent and production
pointer unchanged. The implementation fingerprint includes both the arithmetic
core and receipt adapter. Previous F32 manifests keep their original -298 unit;
new budgets use -2148. A same-key mutation from a different implementation is
refused; old incomplete operations require their original owner. A verified
old artifact may be reverse-restored through a separate declared operation.

## Verification recorded in this continuation

The actual dependency-free Rust source was compiled locally with Rust 1.96.0.
Nine focused numerical tests passed, covering adjacent radii, low-mantissa
updates, subnormals, exact sums at opposite finite extrema, 1024-element limits,
mixed precision, signed zero, nonfinite values and invalid radii. This is an
actual numerical-core run, not a complete runtime or installed-owner test.

New cohort tests cover mixed-dtype full-byte restore, group rejection, actual
SIGKILL recovery at four durable boundaries, legacy-format F32 read/restore,
and preservation of incompatible same-key intents. The legacy compatibility
fixture is generated from the retained F32 budget implementation; it is not
represented as output from an old running binary. Pinned Rust 1.95 repository
CI and installed-owner qualification must be recorded separately.

The source/mathematical peer review is included. Current HeptaRuntime remote
dispatch was refused because its request-audit owner was unavailable. No source
gate, resource limit, job, model, service or installed runtime was changed to
make these tests execute.

An independently frozen 288-case differential run also passed against Python
Fraction, comparing the entire scaled integer hexadecimal sum and all receipt
fields, not only the admission boolean. It includes 271 valid cases and 17
precise refusals with broad exponent, sign, subnormal, adjacent-value and
1024-element coverage. The production arithmetic source hash was checked before
and after. This consumed 2.410 seconds wall time and made zero model/cohort calls.
The differential subdirectory retains the actual execution script, protocol,
compiler/process results and summary; its absolute paths record that run and
must be mapped explicitly for independent reproduction. Full declared inputs,
rational expectations and operation events are retained in the private
content-addressed evidence package, with their hashes in the protocol/result.
