# Actual 159-weight affine computation in HIA v8

**Completed, exit 0.** The fixed three candidates each completed all 396 cached first-world rows: **1,188 native dot/decoder calls**, zero transport refusals, zero differences from the independent exact Fraction oracle across all six scores, selected action and complete tie mask. Comparison with the separately pinned original F64 actions also found zero mismatches. This is an arithmetic qualification on the predeclared inputs, not model-quality acceptance or a production deployment.

Measured CPU for input preparation and both qualification attempts totals **34.768259 seconds**, below the frozen 120-second limit. The final attempt used 25.828838 CPU seconds and 26.271772 wall seconds. The first, failed attempt remains recorded: exit 1, 8.742225 CPU seconds, `E_HIA_OPCODE` because a wide buffer-load opcode requires program v9. The corrected source implements that read using v8 byte loads, shifts and OR. The program stays v8; `CONTRACT.json`, Q96, scalar bounds, candidate set and frozen inputs are unchanged.

## What runs natively

`affine159.hia` performs three dot products of 53 terms, adds the corresponding parent continuation scores, and chooses the first maximum under the complete legal mask. Python's codec only decodes the original binary64 words and serializes exact integers. The independent Fraction dot product appears exclusively in the qualification oracle; its computed scores are never supplied to the kernel.

The 3,496-byte input is an eight-byte header followed by 218 signed two-complement 128-bit little-endian numerators: 159 row-major weights, 53 features and six parent scores. Every scalar has denominator exactly `2^96` and absolute value at most 32. A binary64 value that is not an exact multiple of `2^-96` is refused; there is no rounding, truncation, saturation or outcome-dependent domain expansion. Numeric positive and negative zero both encode as zero.

The header is `A1`, tick, mask and four zero bytes. Legal shapes remain tick 0–5 with mask 51/55/59, or tick 6 with mask 49. All 218 numeric bounds, the header and both buffer extents are checked before the first output write. Status 10 denotes a header/extent error, 11 an illegal shape, and 12 a scalar outside the fixed domain. Every refusal must preserve the complete caller output buffer.

The 232-byte output contains action, tie mask, six reserved zero bytes, six signed 256-bit score numerators at denominator `2^192`, and 32 bytes of product scratch. Only actions 1, 2 and 3 receive a residual; the other parent scores remain unchanged. Actual weights and features enter the HIA multiplication, not precomputed residual scores.

Unsigned 16-by-16-byte schoolbook multiplication produces a 32-byte product. For two-complement operands, the kernel subtracts each negative operand's counterpart from the upper 16 bytes, implementing `unsigned_product - sign_left*unsigned_right*2^128 - sign_right*unsigned_left*2^128` modulo `2^256`. Accumulation and signed comparison also run in HIA. The admitted domain guarantees exact intended arithmetic: each input numerator magnitude is at most `2^101`, each product at most `2^202`, and `53*2^202 + 2^197 < 2^208 < 2^255`. Zero operands may skip a native product without changing the sum.

## Frozen evidence and results

| Fixed candidate | Parameter SHA-256 | Native / exact / original-F64 actions |
| --- | --- | --- |
| `teacher_support_direct__both_budgets` | `f551e8adf2e77ac69a79dd2c6c7d7066984feded3ce1728d534d3bbaa7382e89` | 396 / 396 matched; zero refusals |
| `teacher_support_direct` | `9aab1f9033f564c9d0b20fd856cb4d0b7614604b4ee92e5eb809d1d32347b142` | 396 / 396 matched; zero refusals |
| `teacher_support_adam` | `202a5653541a1bb23b5ac4234527ba4ae71117348f06b7382321f16f0d829d3d` | 396 / 396 matched; zero refusals |

The fixture uses the old `development_000` cache and its original 396 fee-augmented rows. The original, pinned `feature_rows` assembles the 53 columns from cached H49 plus saved metadata; there are no encoder calls. Parent scores come from the already frozen F64 analytic-terminal decoder. Original F64 comparisons use saved actions from the pinned completed evaluations. They do not claim score-bit equality between exact dyadic arithmetic and rounded F64 execution. All actual rows happened to have unique exact winning actions; ties are exercised by the declared synthetic cases.

The 28 synthetic cases cover every legal tick/mask shape, signed extrema, negative parents, cancellation, signed zero, first-index ties, and positive/negative products of magnitude `2^-192`. All 2,052 malformed-input tests preserve output bytes and red zones. Six codec refusals include positive/negative `2^-97`, the smallest binary64 subnormal, a value just above 32, infinity and NaN; these make zero native calls. Every actual scalar passed the unchanged Q96 domain audit. The harness retains per-row refusals and F64 discrepancies if they occur and fails complete actual qualification when any actual request is unrepresentable.

## Compiler, admission and ctypes are distinct

The original compiler is pinned by its complete 513-file manifest. Its original Worker made 16 calls, including real import, verification, native emission, encoding verification, workload evaluation and adoption. Formal evaluation completed six native calls; three additional `HIAAgentService.invoke_lease` calls checked the issued generation-1 lease and owned buffers. That lease was successfully released.

The 3,268 ctypes calls comprise 28 synthetic cases, 2,052 atomic refusals and the 1,188 real candidate-row computations. They use the identical emitted ELF bytes, but are reported separately from official service calls; they do not acquire independent lease authority.

HIA source SHA: `fed59c13b8dc9c69266838769817d31957beb1b360e742c3fc1f12dbf8447048`.

Native ELF SHA: `a0ee4cc7e816b752c0cc0ec7fcb80dd7ade7498d1e8cbdc24013be1f75f52e0f`.

`FROZEN_SOURCE.v1.json` records the initial pre-execution freeze. The failed source bytes and receipts remain private. `FROZEN_SOURCE.v2.json` freezes the v8 correction before its execution and binds the same input manifest and numeric contract. `QUALIFICATION_SUMMARY.json` is the sanitized completed result; no pending run is counted.

## Portable reproduction

The data owner must supply the frozen private fixture and the original compiler/runtime. From this directory, use a new private output directory:

```bash
python -B qualify.py \
  --runtime "${FROZEN_RUNTIME:?set the frozen original runtime}" \
  --inputs "${FROZEN_AFFINE_INPUTS:?set the verified private fixture}" \
  --freeze FROZEN_SOURCE.v2.json \
  --output "${PRIVATE_OUTPUT:?set a new private output directory}"
```

The exact executed commands, full per-row receipts, original failure, emitted image and private fixture identities remain in private evidence. The public manifest contains their necessary content pins without machine paths or raw private artifacts. `prepare_inputs.py` is the source-pinned fixture assembly tool; `generate.py` emits the reviewed HIA using the unchanged pinned builder. Neither performs the native candidate dot product.

## Integration boundary

This closes the weight-by-feature affine calculation and decoder gap for the frozen numeric contract and qualification set. It does not implement the encoder, construct features natively, recompute PMFs, execute the full planner, measure production edit cost, or qualify new populations. No retraining, new worlds, fresh512 data or budget-bias candidates are included. Arithmetic agreement does not change the prior quality rejection of a control candidate.

The addon is disjoint from the published recovery and ray-owner packages. Suggested placement is a sibling `affine159_v1` under the existing `experiments/weight/hia_ndu_owner_20261225_7b12/exact_actions_e16e_v1` runtime line. The current owner allowlists and control profile are unchanged. No Git operation, Library upload, deployment or live model mutation was performed.
