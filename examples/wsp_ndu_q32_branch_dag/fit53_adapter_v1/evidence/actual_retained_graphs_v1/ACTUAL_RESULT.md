# HIA retained-graph adapter: actual 20-call result

Date: 2026-12-14 America/New_York.

The previously compiled HIA Q32 branch-DAG kernel was applied to the retained IID (459 states) and OOD (545 states) graphs, under both learned and independent laws. Five fixed modes were evaluated for each group: A, Q26, B35, Q26+B35, and the per-law relaxed maximum.

## Actual execution and binding

All 20 native calls returned successfully, producing 10,040 state values. Every one of the 8,032 comparisons against retained exact fixed-policy values was inside the frozen interval of radius 95/2^32 in original utility units. The largest reported absolute discrepancy was 3.012737038199638e-9. The science receipt was written after 1.1745733730494976 seconds; its final acceptance check was at 1.180959007004276 seconds. ROG transport completion took 1.2793026780709624 seconds and Mac transport 2.387083916 seconds. These are separate nested timings, not additive speedups.

This run performed no new Python/Fraction/F64 reference DP, no model forward, no checkpoint or NPZ decoding, no LP, training, parameter installation, build or fresh holdout. Original retained exact values are the comparator. The prior independent kernel qualification had already completed 78 native calls and 66 exact reference recurrences.

RESULTS.json is 97,292 bytes, SHA256 4495a2eec7ae88c18739f613a607cd99b83df9a3f97a9aefbf0344e5c3bd8a98. Root read its two stable-version chunks, verified the complete hash, read all 20 separate mode reports and checked their exact agreement with the combined result. Root also checked count conservation and each reported maximum error against the frozen rational radius. This receipt audit does not claim a second independent decoding of all private interval records.

## Model-quality result

| World | Law | Arm | Certified loss states vs A | Certified gain/nonloss states vs A | Unresolved | Root gain interval vs A |
|---|---|---|---:|---:|---:|---|
| IID | learned | A | 0 | 0 | 459 | [-2.00844443091e-8, 2.41533779852e-8] |
| IID | learned | Q26 | 0 | 31 | 428 | [0.247887407834, 0.247887452072] |
| IID | learned | B35 | 51 | 86 | 322 | [0.0222849030369, 0.0222849472747] |
| IID | learned | Q26_B35 | 46 | 93 | 320 | [0.249670201386, 0.249670245624] |
| IID | learned | RELAXED_MAX | 0 | 247 | 212 | [0.249670201386, 0.249670245624] |
| IID | independent | A | 0 | 0 | 459 | [-2.00529834751e-8, 2.41848388191e-8] |
| IID | independent | Q26 | 0 | 31 | 428 | [0.255509741109, 0.255509785347] |
| IID | independent | B35 | 24 | 113 | 322 | [0.0388551917563, 0.0388552359941] |
| IID | independent | Q26_B35 | 24 | 115 | 320 | [0.258618158724, 0.258618202962] |
| IID | independent | RELAXED_MAX | 0 | 257 | 202 | [0.258618158724, 0.258618202962] |
| OOD | learned | A | 0 | 0 | 545 | [-2.10159351803e-8, 2.32218871139e-8] |
| OOD | learned | Q26 | 0 | 0 | 545 | [-2.10159351803e-8, 2.32218871139e-8] |
| OOD | learned | B35 | 49 | 24 | 472 | [-0.00271245331102, -0.00271240907320] |
| OOD | learned | Q26_B35 | 43 | 24 | 478 | [-0.0114607639291, -0.0114607196913] |
| OOD | learned | RELAXED_MAX | 0 | 124 | 421 | [0.0602224110014, 0.0602224552392] |
| OOD | independent | A | 0 | 0 | 545 | [-2.12281843025e-8, 2.30096379917e-8] |
| OOD | independent | Q26 | 0 | 0 | 545 | [-2.12281843025e-8, 2.30096379917e-8] |
| OOD | independent | B35 | 47 | 26 | 472 | [-0.0590424330845, -0.0590423888467] |
| OOD | independent | Q26_B35 | 40 | 27 | 478 | [-0.0115805331558, -0.0115804889180] |
| OOD | independent | RELAXED_MAX | 0 | 74 | 471 | [0.0627191897541, 0.0627192339920] |


The zero-tolerance arithmetic gate deliberately keeps intervals straddling zero UNRESOLVED. Measurement completion does not make every candidate acceptable. B35 and Q26+B35 still produce state losses and OOD root losses. Their IID root gains do not repair those failures.

A and Q26 have the same original OOD action-vector digest. Their entire native OOD input packets and output packets are byte-identical within each fixed law. Under the same original graph, equality of the complete policy implies equality of the finite ideal-real recurrence by reverse induction. This is a separate structural equality argument; the original arithmetic-only reports remain unchanged and still say UNRESOLVED around zero. A broader statewise structural refinement is not claimed in this receipt.

## NDU objective gap

For the retained four-group normalized objective with fixed nonnegative root weights 1/4, the same shared Q26 policy gives a certified lower bound of 573311887/4294967296 = 0.13348457566462457. Separate per-law relaxed maxima give an upper bound of 710571559/4294967296 = 0.1654428334441036. The gap is 17157459/536870912 = 0.03195825777947903.

The relaxed upper allows independently optimized policies across laws. It is therefore an upper bound, not a jointly realizable neural-weight solution or a proof that an edit can achieve it. The OOD groups account for most of this gap; the unresolved work is finding a shared observable-state policy and feasible weights that improve the global objective while respecting retained-state constraints.

The 95/2^32 interval covers the fixed quantization bridge to the stored normalized graphs. Additional recorded bounds distinguish raw-word probability mass, future fees, absolute accumulated charges and the historical binary64 profile. It does not cover unknown environment-law error or real trading profit. No production model changed.
