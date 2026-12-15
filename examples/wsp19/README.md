# WSP19 · Joint review of price, cash and NDU

The review checks whether an offline edit's apparent benefit survives removal of any two days. This standalone example reuses the existing HeptaRuntime HIA kernels for reversible F32 writes and finite selection. Two new HIA Core v8 kernels compute joint bounds and select one edit across all conditions. The CLI runs independently of the service. It has no deployment or order route.

**Main finding.** On six previously studied days the archived 14 in-budget edits all fail, even when restricted to fully observed hours. The outer bound below extends the negative result to a continuous ball of final-layer effective readouts. The bound depends on the fixed features, continuation values, scoring maps, complete-hour subset and episode convention. An upstream representation or policy change requires fresh analysis.

## Build and verify

Use Linux x86-64 GNU, C++17, Make, OpenSSL development headers, Python 3.11+, NumPy and the trusted [Hepta compiler at 4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478). Run from this directory.

```sh
make test HEPTA_SRC=/path/to/Hepta
target/wsp19 < days.tsv
target/wsp19 --images "$SOURCE_SHA256" "$PANEL_SHA256" < days.tsv 3< images.bin
```

The compiler assembles and verifies all four programs, directly emits relocatable objects, and checks source, machine-text and ELF hashes before linking. The two existing programs are read from `../../crates/hepta-weight-neuron/hia` in the [R18 base](https://github.com/TrillionniumFoundation/hepta-runtime/tree/46d56b40e01ef495c7962034f5ed8a0892220e31). The byte helpers follow the WSP17 grouped reduction. No prebuilt executable is required.

Seven test groups include exhaustive subset checks on 1,024 random candidate panels, malformed records, coverage, gains concentrated in two days, quantization ties, extreme values, deterministic selection and synthetic F32 apply/inverse checks. The native verifier independently sorts daily scores and compares every bound and every decision with HIA. The Python tests also compare against enumerating all pairs of omitted days.

## Input and binding

Use one tab between fields, one line per day and a literal header.

```text
candidate	words	day	total	known	price	cash	ndu
```

- Use 1–64 contiguous candidate groups. The ID is a 64-character lowercase SHA-256. Words counts changed F32 body positions. Aggregate-only review allows 0–2379. A price edit with images can touch positions 66–2378 inclusive. The ACT head is locked.
- Repeat the same increasing 3–366 integer day IDs in 0–2147483647 for each candidate. Total is 1–1000000 scheduled slots on the day. Known counts slots included in paired replay. Both counts must match across candidates. The upstream collector must verify identical slot identities, labels, observation times, fee and missingness masks. Matching counts alone cannot prove pairing.
- The last three integers are the nearest millionths of **daily paired sums**, rounded once after differencing. Positive means improvement. Use baseline NLL minus edited NLL, edited cash minus baseline cash in bp, and edited utility minus baseline utility. Count each hourly NDU exactly once. Each absolute integer is at most 2^39. Failures return a nonzero status and no receipt.
- Optional image mode requires the source digest and exact TSV digest recorded by an independent collector. Supply an inherited read-only regular file on descriptor 3, containing the 9,988-byte source followed by one canonical 9,988-byte image per candidate in TSV order. A content digest binds each candidate. Before each preview the reader checks all 2,379 native little-endian F32 values in each image for finiteness, including untouched and locked words. The host builds a sorted compare-before-write tape, checks every changed word, applies it on a copy, verifies the complete image, reviews the panel, then reverses and checks every byte, including on ordinary evaluation errors. The private copy is discarded on abrupt exit. All evaluations and selection must succeed before any receipt is written. A malformed late candidate withholds the whole receipt. A valid negative evaluation instead contributes its rejection mask. Aggregate-only mode has no weight access and emits null inverse fields.
- This review consumes external observations. Input commitments bind bytes but cannot establish forward provenance, absence of leakage or norm eligibility. The producer owns those checks and any source-specific profile invalidation. Filter the menu to admissible candidates before relying on an offline selection. Review each stress scenario separately and require the *same* candidate to succeed in all relevant scenarios.

## Decision

For each metric, let `g[d]` denote its supplied integer paired gain. Set `x[d] = 2*g[d] - 1` to subtract at most a half-millionth of rounding uncertainty. This assumes accurate paired inputs before the one daily rounding. Larger numerical or data uncertainty needs separate treatment.

For any deletion set with at most two days, the retained sum is the full sum minus the deleted sum. The largest deleted sum equals the sum of the two largest positive entries with zero padding. HIA accumulates the sum and those two entries independently for each metric, in linear time and constant auxiliary space. Even at the largest admissible magnitude, 366 times (2^40 + 1) is below 2^50. These bounds concern sums, with no asymptotic sampling claim.

The receipt gives `sum_micro` and `delete2_lower_half_micro` in price, cash, NDU order. Failure bits 1, 2 and 4 mark nonpositive lower bounds. Bit 8 marks any incomplete day. All four conditions are mandatory. Among survivors HIA minimizes `2^50 - lower_ndu`, with ties resolved by fewer changed words and then smaller digest. The offline pick is null if all fail. A successful comparison against a weak baseline need not beat WAIT or yield positive cash. The review must be combined with an absolute economic test when that is the objective.

## Native recomputation on Y

`target/wsp19-forward` takes a separate binary packet. It accepts no logits, daily scores, action arrays or supplied review totals. After verifying both image and packet commitments it reconstructs each readout from the same edited scratch bytes whose inverse is checked. The original final weight vector and bias, post-GELU cache, labels, agenda and settlement observations are external inputs. The encoder, first-layer LoRA and GELU are outside this route. Only A3 body words 1610–2377 can change.

Use the same read-only image bundle convention as above. A shell launcher can run

```sh
target/wsp19-forward --images "$SOURCE_SHA256" "$PACKET_SHA256" < raw.packet 3< images.bin
OPENBLAS_NUM_THREADS=1 python3 -B forward_archive.py "$R14" > target/fwd.json
cmp forward_archive.json target/fwd.json
```

From Python, `forward_packet.native_forward(binary, m, images, mixes, pinned=expected_digest)` creates the packet from NumPy arrays and passes a sealed, read-only image snapshot. Supply candidate bytes in order, excluding the source, and one frozen Fraction per image. A coefficient of one uses the edited endpoint and zero the histogram. The optional pin checks an independently frozen packet. Without it, the wrapper computes a consistency digest on the supplied arrays. The producer remains responsible for cache provenance, chronological validity, calibration ownership and freezing the mix before evaluation. No inference about those properties follows from self-hashing a packet.

The Y wire layout has no padding. All fields use little endian and arrays use row-major order. A digest in the binary packet occupies 32 raw bytes. Command arguments are lowercase hex digests.

| Order | Encoding | Contents |
|---|---|---|
| 1 | 8 bytes, u32, u32 | ASCII WSPY019 plus one zero byte, observed count n in 1–360, candidate count k in 1–64 |
| 2 | digest | Source adapter |
| 3 | k × (digest, u32, u32) | Unique edited adapter, reduced numerator and positive denominator up to 720000000 |
| 4 | F32[768], F32 | W and b for the frozen scorer |
| 5 | F64[7], F64[4,3] | M levels, V by slot and remaining rights |
| 6 | I32[n], I32[n], I32[n], F64[n] | Increasing slot IDs in 0–359, labels in −1 to 6, integer day, current decision cost |
| 7 | F64[360,3,2] | Gross and settlement cost at 1, 250, 1000 ms. A missing pair uses two NaNs |
| 8 | F32[n,7,768] | Frozen H. Each input uses seven marker vectors |

The native loop promotes F32 to F64, evaluates `H · (W + B3 A3) + b` in ascending feature order and disables fused contraction. A digest covers all n × 7 unrounded little-endian F64 logits. Each absolute logit is bounded by 8192, and raw NLL uses log-sum-exp. Days contain 40 scheduled slots, with nine chronological days in three equal blocks. The first 120 slots fit a seven-class histogram with 0.5 pseudocount per class. The middle block is reserved for external choice of the mixture. The last three days are used once per supplied proposal. Observed labels enter NLL. Joint coverage requires a label and all three quote pairs. A missing input forces WAIT.

The native policy computes the WAIT-relative advantage of Call and Put at each endpoint, rounds each to 1e−7 with ties to even, then compares their rational mixture with exact integer cross-products. Ties favor WAIT, then Call, then Put. Two rights reset every four slots. Nominal cash and NDU use 250 ms and 0.1 bp. The sweep contract uses `clip(cash + 15/16 continuation)`, with no preliminary clipping of cash. This differs from the preclipped-instant convention of the separate archival control below. A missing traded quote contributes a hole, no observed cash, and lower/upper utility continuations of −4 and 4. The twelve stress bits are ordered by ascending latency and then by fees 0, 0.1, 0.25 and 0.5 bp. Any hole, nonpositive cash sum or nonpositive lower utility sum blocks selection.

The host constructs daily gains against histogram NLL and WAIT cash/utility. The receipt includes the digest of the corresponding canonical TSV with day IDs 1–3 and the ordinary HIA rejection mask. Selection requires the full intersection described below. The two routes share identical transaction code in `core.hpp`. All outputs remain offline.

Six additional native test groups cover analytical predictions, order and pairing, altered inputs, failed stress, missing quotes and locked tensors. The independent archive check compared 77,952 ordered logits across the source and 31 archived edits. All 32 digests agreed with an independent NumPy evaluation and 31 images were restored. The held-out labels numbered 114, joint coverage was 109/120 and no candidate passed. This check uses predetermined alternating mixes solely for arithmetic verification.

## Independent archival replay

The optional commands need NumPy and an authorized, unpacked R14 evidence directory. They read the R13 native package and WSP12 controller inputs under it. Only aggregate outputs belong in this repository.

```sh
OPENBLAS_NUM_THREADS=1 python3 -B archive.py "$R14" > target/replay.json
OPENBLAS_NUM_THREADS=1 python3 -B bound.py "$R14" > target/bound.json
cmp replay.json target/replay.json
cmp bound.json target/bound.json
```

The script verifies the pinned files and 32 distinct image digests, recomputes the final scorer on 348 cached post-GELU states and checks the source against all 2,436 archived logits. The maximum error was below 9.61e-7. Only A3 changes across these 31 old proposals. NumPy performs the research forward pass. HIA performs actual F32 exchange, joint review, selection and inverse verification. This separates the host responsibilities from the weight kernels.

The later six historical days comprise 240 scheduled slots. The fixed four-slot controller starts with two rights, next-slot table V, discount 15/16, signed levels and a WAIT-first tie rule. Cash uses actual signed gross minus spread and the indicated fee. Hourly NDU nests clipping to [-4,4] of each instantaneous cash and of each discounted addition. Utility sums across independent hours. Decisions use the currently available observation before any outcome filtering. For a common conditional diagnostic, retain hours where all four inputs, labels and two-sided settlement data are present. Full-schedule review keeps those same measured gains but declares every dropped slot uncovered. The conditional subset is selected using ex-post availability, so it cannot establish future quality.

| Scoring map | Complete slots at 1 / 250 / 1000 ms | Edits passing all three on complete hours per scenario | Passing within the archived budget |
|---|---|---|---|
| Raw softmax | 172 / 168 / 164 | 1–3 of 31 | 0 of 14 |
| Fixed affine sensitivity | 172 / 168 / 164 | 5–6 of 31 | 0 of 14 |

The affine case applies the old coefficients hypothetically. Changed images cannot inherit a source calibration approval. The historical caps are 0.5% per layer and 0.25% globally, checked against sealed per-image metadata. The out-of-budget controls are intentionally included to expose false positives. Both fees (0.1 and 0.5 bp), three lags, two coverage treatments and two probability maps yield 744 verified exchanges and inverses. The 12 conditional menu picks all violate the archived norm gate. All 12 full-schedule menus abstain. The scenarios share observations.

## Why the last layer cannot pass this particular robustness test

The independent `bound.py` argument covers a continuum, extending beyond the 31 enumerated edits. It fixes the post-GELU features, the historical decision rule and conditional hours. Write the effective final row as `r0 + δ`, where r0 is the F32 parent readout. Use radius R = 0.00213, slightly larger than 0.005 times the parent norm (about 0.00208219). The scope is the effective row in this ball. Any conversion from factor constraints to an effective row must independently respect the radius. Allow each logit additive error up to 1e-5 and pairwise action-score error up to 1e-8.

For each action pair, absorb the optional affine probability map into their seven payoff differences g. Add the pairwise error budget to g. Multiply the comparison by the positive softmax denominator, cancel the common bias and subtract the same feature shift from all logits. Define

```text
D_i = H_i - H_3
a_i = g_i exp(H_i r0)
t_i = D_i δ
```

The program rounds a_i upwards and tests the resulting upper bound on the exponential sum. With |t_i| ≤ 0.1, the exponential remainder is between zero and (13/25)t_i². This follows by bounding the series after its quadratic term by a geometric series of ratio 0.1/3. Independent logit noise contributes at most 2e-5 times the absolute coefficient. Cauchy–Schwarz then gives the upper bound

```text
sum(a) + R ||sum(a_i D_i)||₂
       + (13/25) R² sum(max(a_i,0) ||D_i||₂²)
       + 2e-5 sum(|a_i|).
```

A negative upper bound excludes that action. The checker converts the archived dyadic inputs into exact integers in units of 2^-48, verifies conversion, bounds the parent exponentials with a degree-60 rational series and explicit tail, then uses integer square roots rounded outward. The subsequent two-right path enumeration and cash/NDU comparisons use rational arithmetic. Each slot may choose independently among all actions that survive pairwise elimination. Each hour can independently maximize each metric. This relaxation contains every common readout in the ball. The recorded source action path is checked for membership.

At most one raw day and two fixed-affine days can improve either economic metric under this relaxation. Removing those days leaves an upper bound of zero for the best worst-case paired cash and NDU gains. The unchanged source attains zero. This rules out strict joint improvement under the given deletion rule across all twelve conditional environments. The conclusion is local to these archived hours, effective-row radius, fixed decision map and numerical error budgets. Changing state features, the continuation law, the cost model or the data can change the reachable actions.

## Same edit under twelve execution conditions

The forward route reviews each candidate against the 12 combinations of latency and fee above. For every combination it calls `w19_joint` on the three separately reconstructed daily rows. Thus a positive aggregate cannot hide a loss concentrated on one day. The existing `reject_mask` still describes the nominal condition. The existing `stress_mask` still describes scenario totals. Each bit of `all_condition_mask` rejects that scenario if its joint mask is nonzero, a traded quote is missing, or the floor in millionths of its cash or lower NDU sum is nonpositive. These sums are floating-point research observations. Flooring them defines the ranking lattice, with no guarantee on upstream numerical error.

After every candidate has been restored, the host orders the images by changed word count and then digest. The native `w19_minimax` input is a sequence of 1–64 contiguous groups. One group contains twelve rows of four little-endian signed 64-bit values, in order of cash floor, lower NDU floor, missing trade count and joint mask. The host never swaps candidates between scenarios. The kernel scans every group, intersects all constraints, counts eligible images, and chooses the largest worst-case lower NDU floor. Equal values keep the first sorted image. An empty intervention has zero utility. If nothing beats that intervention while meeting every constraint, the receipt gives `empty_patch=true`, `intersection_count=0`, and a null pick. This exploratory ranking cannot override a candidate frozen on a prior split.

The return word is 256 times the intersection count plus a one-based index, with zero for an empty patch and 65535 for malformed input. This packs at most 64 candidates. A second implementation computes the intersection and the worst scores using standard C++ algorithms and checks the winning digest through the older audited selection path. The differential test independently calls the HIA object on 2,080 synthetic candidates grouped by all 64 allowed sizes. It exercises ties, missing values, malformed records, and disjoint scenario winners. A raw-packet fixture switches the winner between nominal and worst-case utility, then forces abstention despite two positive nominal and aggregate results. The archive replay evaluates 31 edits across 372 joint scenarios. All failed full coverage, so the common set was empty.
