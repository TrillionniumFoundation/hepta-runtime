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

The independent multi-tensor cohort API and its F32-represented norm accounting
retain their existing F32/F16/BF16 domain. F64 support in the raw artifact API
does not extend that norm calculation or the ridge planner's F32 lowering.
HIA research kernels and the host artifact bridge remain distinct components;
this change alone does not qualify an end-to-end HIA model or its NDU objective.

## Validation scope

The new unit and artifact tests exercise binary64 offsets, exact signed-zero
and subnormal words, low-mantissa changes, invalid widths and nonfinite values,
an actual safetensors patch, exact retry reuse, full-byte restore and rejection
without a visible partial candidate. Their execution results, full repository
gates and any external MCP qualification must be recorded separately. A source
change or a local test does not change the currently installed runtime.
