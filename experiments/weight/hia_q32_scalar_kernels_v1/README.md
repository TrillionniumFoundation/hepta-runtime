# Q32 scalar arithmetic kernels

This directory contains three standalone HIA scalar programs, two exact
integer references, fixed synthetic workloads, and a source-level arithmetic
proof. Each HIA program has one exported function and uses primitive
hepta.hia.program.v6.

Actual execution is summarized in [QUALIFICATION.json](QUALIFICATION.json),
which binds source, workload, Core, object, final image, and retained measurement
digests. The reference runner independently checked all 57 fixed function cases
using the exact public reference files in this directory.

## Files and contracts

Let S=2^32, U=2^64-1, P=L*e, and T=r+eta+ceil(P/S). Every scalar input is u64.

| Program | Function contract | Fixed workload |
| --- | --- | --- |
| source/error_step.hia | Return T iff P<=U and T<=U; otherwise trap. | workloads/error_step.workload.json: 14 cases |
| source/advantage_gate.hia | Return a u64 0/1 after the ordered-gap and checked-threshold procedure below. | workloads/advantage_gate.workload.json: 17 cases |
| source/error_step_wide.hia | Return T iff T<=U; otherwise trap. | workloads/error_step_wide.workload.json: 26 cases |

The error-step parameter order is r_raw, eta_raw, gain_raw, e_next_raw. The
wide version computes the product through four 32-bit limbs, so a representable
scaled result is not rejected merely because the unscaled product exceeds U.

The gate parameter order is q_new_code, b_new_raw, q_old_code, b_old_raw,
margin_raw. If new_code<old_code it returns 0 before summing bounds. Otherwise
it computes gap=new_code-old_code and checks both additions in
required=b_new_raw+b_old_raw+margin_raw. It returns 1 iff gap>=required.
An overflowing required value traps on this latter path.

Ordered centers may represent signed i64 Q32 raw values using
code=signed_raw+2^63. The offset cancels exactly in the gap. Bounds and margin
are nonnegative raw values in the same scale and unit.

source/q32_reference.py specifies the v1 error step and gate with exact
integers. source/q32_wide_reference.py independently specifies the wide result
using an arbitrary-precision full product, rather than reproducing the limb
implementation. Both distinguish InputRejected from ArithmeticTrap and have
no automatic runner or file I/O. These public reference files have their own
identities; qualification of another reference file does not qualify them.

## Fixed controls and integer preservation

The three workload texts are fixed. The first 14 wide inputs match the 14 v1
inputs, and only zero-based cases 8 and 13 change their expected behavior:

| Case | Input r,eta,L,e | v1 | Wide |
| --- | --- | --- | --- |
| 8 | 0,0,4294967296,4294967296 | trapped | returned 4294967296 |
| 13 | 0,0,18446744073709551615,2 | trapped | returned 8589934592 |

The 12 additional wide cases cover nonzero limbs, the maximum low-limb
product, high scaling, both cross-term additions, the low-product quotient,
final rounding, residual/eta overflow, and exact maximum results. They do
not change the v1 workload. The wide labels are 17 returned and 9 trapped.

Preserve the workload JSON bytes or use an exact-integer decoder. Some values
exceed 2^53 and must not pass through a binary64 numeric representation.
Invalid types or out-of-range arguments are admission failures; they are not
synthetic in-function overflow controls.

## Proof and qualification

[ARITHMETIC_PROOF.md](ARITHMETIC_PROOF.md) proves the three source contracts
under the stated checked-integer semantics. It also explains the deliberately
different return domains of the two error-step versions.

The completed fixed workload results are:

| Function | Cases | Returned | Trapped | Both native arms and VM match |
| --- | ---: | ---: | ---: | --- |
| error_step | 14 | 10 | 4 | yes |
| advantage_gate | 17 | 15 | 2 | yes |
| error_step_wide | 26 | 17 | 9 | yes |

Each program used the identical binary in the two named evaluation arms:
57 function cases and 114 native invocations in total. This establishes the
listed return/trap behavior; the arm names do not imply an optimization gain.
All three images contain directly emitted machine code and use the external
linker recorded in their build receipts.

The exact advantage_gate image also passed the independent scalar Safe Core
machine checker. The recorded queries are one SAT caller-contract nonvacuity
check and four UNSAT counterexample checks for modeled memory bounds, SysV
preservation, termination, and Core-to-final-image return/abort refinement.
This result is scoped to the retained image and explicit caller, loader,
checker, and solver assumptions. It does not extend to the mul/div/rem
operations in the error-step programs.

The public references were executed separately after their own source freeze:
14/14, 17/17, and 26/26 cases matched, with source bytes unchanged. Reproduce
that inexpensive reference check from the repository root with:

```sh
python3 -I -B experiments/weight/hia_q32_scalar_kernels_v1/verify_references.py
```

The command checks the integer references; it does not rerun a native build.
The complete original execution cost ledger was not recovered, so no speedup
or complete-cost claim is made. The source theorem, finite observations, and
scoped gate machine proof remain separate evidence.

The two error-step kernels use mul/div/rem. A machine checker that excludes
these operations cannot qualify them by accepting the gate or by observing
that their programs are small. An arithmetic return does not establish the
origin of supplied bounds or an application-level property.

This experiment adds source and fixed synthetic controls only. Runtime code,
MCP tools, default profiles, release metadata, and existing qualification
requirements are unchanged.

## File identity and license

[PUBLIC_FILE_MANIFEST.json](PUBLIC_FILE_MANIFEST.json) records the exact UTF-8
bytes and SHA256 of the twelve content files. It excludes its own hash to avoid
self-reference. Regenerate affected entries whenever a listed file changes.

These new contributions follow the repository's
[Apache-2.0 contribution terms](../../../CONTRIBUTING.md#reporting-and-license)
and [LICENSE](../../../LICENSE). Existing repository copyright and third-party
notices remain in place.
