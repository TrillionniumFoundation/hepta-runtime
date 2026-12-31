# Exact binary64 weight artifacts

The single-tensor `weight_artifact_patch` and its recorded reverse operation
accept finite `F64` safetensors elements alongside `F32`, `F16` and `BF16`.
Each F64 element is supplied as exactly sixteen lowercase hexadecimal digits
encoding its eight little-endian bytes. No JSON floating-point value, cast to
F32, arithmetic update or implicit quantization is involved.

This allows a separately reviewed binary64 research head to retain its original
parameter words when creating a candidate artifact. It does not run that head,
evaluate a task, register scientific evidence or activate a model. Production
eligibility and behavior-evaluated flags remain false on artifact creation.

## Example element

For a declared F64 tensor, the following edit changes the number 1 to its next
larger representable binary64 value. These two values would collapse to the same
F32 value; the patch preserves the one-bit difference.

```json
{
  "index": 0,
  "expected_hex": "000000000000f03f",
  "replacement_hex": "010000000000f03f"
}
```

The request also requires the original full-file SHA-256, the selected tensor
name and an admitted source path. Up to 1024 distinct elements of one tensor can
be changed. Descriptor-derived extents, index ordering, exact old-byte checks,
the 2 GiB file ceiling and immutable candidate publication remain in force.
F64 NaNs and infinities are refused in either the expected or replacement word;
signed zero, subnormals and finite extremes are preserved exactly. Restore uses
the recorded inverse bytes and verifies the full restored source identity.

## Exact mixed-precision cohort budgets

The multi-tensor `weight_cohort_patch` API accepts F64, F32, F16 and BF16 members
under one checkpoint identity and one joint L2 budget. It still permits at most
32 unique tensors and 1024 total elements; splitting tensors or issuing many
requests does not create a larger single transaction. Smaller storage types
embed exactly in binary64, while F64 words retain every represented bit.

For each represented before/after pair, the owner computes the exact real-number
difference, squares it without floating-point rounding, sums all selected
elements, and compares the result with the exact square of the represented F64
radius. A zero budget permits signed-zero changes but rejects a one-bit change
to any nonzero value. NaNs and infinities are refused in either the source or
replacement word. No `sqrt`, floating subtraction, float square or F32 cast is
part of the norm decision.

Every finite F64 value has magnitude below `2^2098` in units of `2^-1074`.
A difference has magnitude below `2^2099`; the sum of at most `2^10` squared
differences is strictly below `2^4208` in units of `2^-2148`. The implementation
uses 66 little-endian u64 limbs, or 4224 bits. Each multiplication accumulator
holds one 64-by-64 product, one existing u64 limb and one carry; its maximum is
`2^128 - 1`. Addition, subtraction and carry propagation reject overflow rather
than wrapping. The finite nonnegative radius uses the same integer units, so
comparison remains exact even for minimum subnormals and opposite finite maxima.

The receipt records `squared_update_unit_exponent: -2148`, the exact integer
sum as hexadecimal, the radius bits and the arithmetic identity. Previously
published F32 cohort manifests retain their original `-298` unit and identity;
readback must interpret the stored exponent, not assume a common scale.
New cohort manifests use the expanded arithmetic identity. Existing records are
not rewritten. Because journal intent binds implementation bytes, an old
incomplete request cannot silently resume under this changed implementation;
its original owner/source remains required for reconciliation. Restoring an
already verified old artifact creates a new reverse operation with a new key.

One private directory publication still commits all model bytes and reverse
edits together. Neither source nor incumbent pointer changes. Optimizer state is
not migrated, and stateful training continuation remains outside the contract.
The existing F32 linear guard and ridge planner keep their own F32 arithmetic;
this cohort extension does not widen those APIs or qualify HIA model execution.

## Validation scope

The unit and artifact tests exercise binary64 offsets, exact signed-zero and
subnormal words, low-mantissa changes, invalid widths and nonfinite values,
mixed-dtype member/global budgets, immutable safetensors publication, exact retry
reuse, and full-byte restore. Separate subprocess tests kill the owner at its
intent, staging, publication and completion boundaries for both original F32 and
mixed F64 cohorts, then reconcile with the original request. Their execution
results, full repository gates and external MCP qualification must be recorded
separately. A source change or a local test does not change the installed runtime.

