# Native F64/dyadic128 F32 box projection: completed functional qualification

The frozen v2 source was published before execution at `31aeb8c4a8826baf1bd5274c11f197c7cc7e3c22`.
The unique native run and independent posterior review now pass: 44 calls, 1,360 valid coordinates,
33 structural refusals, seven empty intervals and 277 unchanged pins. This delta contains results,
an independent review implementation and a detailed Chinese report; the frozen source and protocol
remain unchanged.

Read [the actual result](ACTUAL_RESULT_ZH.md) and [the independent review](INDEPENDENT_EXECUTION_REVIEW.json).
The 541-member private evidence archive is identified in `PRIVATE_RETENTION_SUMMARY.json`.
Parameter arrays, coordinate-level native bytes and the executable are retained privately.

The kernel handles original finite F64 centers and canonical unsigned128 dyadic radii. It does not
replace full196 R4, model behavior, NDU quality or transaction-owner admission. There are zero model,
training, Actor, value-DP and new checkpoint calls in this stage. Existing v1 remains unchanged.
Preparation failures and the first blocked review remain in the preceding commit.
