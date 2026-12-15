# WSP20 · HIA localization and reversible PRICE edits

The full weight-only blind proposals twice selected the seven largest absolute base readout coefficients. Their activations are zero on all 348 archived inputs. This offline agent instead scores columns from the fitting activations and the frozen scorer. It can skip proposals whose requested direction is unreachable. It uses no gradient steps, labels for localization, or changes to a live service.

## One execution

1. The [native reachability screen](../reach/README.md) receives slot numbers, costs, a calibration profile and a continuation table. The two goals that require a Call under fixed v8 calibration are pruned before the proposal callback runs. A Put or either direction passes to review. Classification is outside this screen and proceeds separately.
2. The host verifies the pinned archive, reconstructs the input to the final layer, centers it across the seven alternatives and forms the centered parent scores. The first 79 states give 553 unlabeled rows. It rounds activations and scores to the nearest multiple of 1/4096 using ties to even.
3. `w20_moment` accumulates the 768 signed integer products of each row with its score across four chunks. The normalized vector has cosine 0.99999999946 with the full-precision fit direction. Of 768 columns, 92 are zero on the fit archive. The integer statistic is zero in 482 positions. Zero covariance after quantization is weaker evidence than absence of activation.
4. `w20_locate` returns ranked coordinates, replacement values and the linear objective improvement in fixed point. It finds the best seven or fewer positive improvements for each of eleven amplitudes. No selected column is inactive. A new random permutation of the 768 input channels leaves all eleven outputs unchanged after applying the inverse permutation for this data.
5. A separate HIA exchange kernel writes the corresponding F32 words to a private copy of the 9,988-byte adapter. The host reads the result, checks both norm constraints, evaluates the cached forward, and runs the v8 controller. A `finally` path calls the HIA inverse, checks the source digest and compares every byte. All 77 candidates and an additional interruption after writing were reversed successfully. The selection kernel is called eight times in an eight-way reduction. The selection rule uses only fit and development statistics. Subsequent scores for all arms are retained for retrospective diagnosis.
6. The decision is **RETAIN_SOURCE**. No deployment function is present.

## Exact scope of the optimizer

Let g be the integer vector of accumulated products, A the old rank-one factor rounded to units of 1/65536, and T = 2048 t for t in 1 to 11. The new scalar B is fixed to positive F32(0.05), so its contribution before selecting coordinates is constant across supports. At a given amplitude replace up to k entries by either −T or T, 1 ≤ k ≤ 7. Minimizing the linearized centered energy on the integer approximation decomposes by coordinate. The better sign is opposite g. The improvement is gᵢ(Aᵢ − newᵢ). Taking the k largest strictly positive improvements solves this finite problem by exchange. Ties use the first coordinate in the current order. In general permutations need not commute with tie resolution.

The reported `linear_gain` omits all positive common units and the scalar B. It is unrelated to trading cash. The optimality claim is for this discrete linear score before the fit guard and the norm checks. The agent can miss better feasible supports under additional constraints, the exact nonlinear loss or NDU.

## Validation

Require fit contrast above 1e−5 and no changed fit or development winners, including rows without labels. Rank eligible candidates by the development pair loss rounded at 1e−12, then by fewer coordinates and lower amplitude. Cross-check the chosen index independently in floating point. Of 77 previews, 54 qualify. The selected candidate changes three A coordinates to signed 10/32 and one B value. The effective row radius is 0.0311242, exceeding the original limit 0.00208219. This experiment permits an enlarged readout radius of 0.04860 while preserving the aggregate and raw-factor limits.

| Historical review on 226 labels | Pair loss | NLL | Correct |
|---|---:|---:|---:|
| Source | 0.706269 | 2.213976 | 9 |
| Selected | 0.698865 | 2.147679 | 9 |
| Source scores divided by eight | 0.690110 | 1.958468 | 9 |

No candidate passed both historical cash and daily NDU windows. The held-back six dates had been seen in earlier research. A calibrated, independent forward on another date is a separate measurement. The report contains only hashes, counts, metrics and scalar diagnostics.

## Reproduction

Use Linux x86-64, a trusted Hepta checkout at [4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478) and the matching [R20 comparison source](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/2e42855e42c7fea85c9ac49cc9bc3ca42416f005/qualification/wsp_r20_20261214). R14 is the private evidence directory. R20 is the qualification directory in that checkout. Keep its sibling R19 source in place.

```bash
set -eo pipefail
make test HEPTA_SRC="$HEPTA_SRC"
make -C ../reach test HEPTA_SRC="$HEPTA_SRC"
make -C ../../wsp19 kernels HEPTA_SRC="$HEPTA_SRC"
python3 -B replay.py "$R20" "$R14" ../../wsp19/target | cmp - result.json
```

The builder rejects indirect or fallback emission and pins source, machine text and ELF digests. It expects the build directory and dynamic loader to be trusted. The host checks references and consumes only contiguous, nonoverlapping little-endian i64 arrays. Each kernel validates lengths and integer ranges before modifying output. A chunk has 1–168 rows and 768 columns, at most 1,024 accumulated rows. The caller initializes the accumulator to zero and owns the row counter. The worst product magnitude is 2³⁰. Sums are bounded by 2⁴⁰. A is bounded by 4096 in integer units. Score products remain below 2⁵⁵. Tests cover malformed last entries, incorrect lengths, prior counts, aliasing, nonfinite input, exact ties, sub-batch composition and signed endpoints.
