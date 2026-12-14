# WSP31 single midpoint: exact geometry passes; unchanged quality gate rejects

## Outcome

The one authorized physical candidate completed normally under host job `1a2762919da-10ced-1ad21` with exit code 0. The scientific outcome is **CACHE_PRIMARY_GATE_REJECTED**, accepted=false. The original parent is retained. Exit 0 records a completed observation, not an accepted repair.

This stage used the one rational midpoint previously certified on the retained anchored LP ray. It performed exactly one parameter encoding and one cached-head screen. It did not search for another scale or direction. No LP, QP, backpropagation, test evaluation, new baseline forward or production parameter write occurred. Because the cached primary gate failed, the conditional original-oracle forward did not run.

The result has three distinct parts:

1. The serialized 90-word head satisfies the specified exact-affine geometry, including the protected first-max rule, the original target margin and the original box.
2. On the retained feature cache, all protected labels remain correct, the fixed target is corrected, 19 previously incorrect rows become correct, and both split mean CE and Brier improve.
3. The unchanged primary gate rejects the same candidate because CE rises on 3,609 previously correct rows. This gate was fixed before observing the candidate. It has not been relaxed.

## Frozen identity and execution

Source was published before dispatch in commit `4dad72e82fce74783a5b7ba20885f90732c3830a`. The execution request SHA-256 is `3cac671d7d8705632e967f4baa45da3c0c5217e3bd248a7d6948c4a1e6457e3a`; source SHA-256 is `5daeb0e1c39db5b3ab494b093b6720daf1d76e6af2ff31eff3b66c6e99d2ca7e`; plan SHA-256 is `dd580ade896d2072d9b98dcf7811abee28af5f234a5685d3f93f80326f88dde7`.

The stable request key was `wsp31-single-midpoint-20261214-5177-v1`. The host launch receipt says launched, reused=false. The request digest is `877b2b9c0169ec5158ad3623ed7e721a63457aae30a5c96e28b087c4a3a25580`. The authoritative terminal receipt says succeeded, exit 0, not timed out, and complete stdout/stderr. Stdout is 817 bytes and stderr is empty. The staging and dispatch chain is included in this directory.

The scientific wall time was 2.2324577749241143 seconds and process CPU time was 2.068794889 seconds. The resource contract remained one CPU, 4 GiB, a 120-second pre-forward phase, a conditional 780-second forward, a 900-second inner total and a 960-second host limit. Completed rejection exited immediately.

## Parameter encoding and exact geometry

The parent is `trained_anchored_folded`, SHA-256 `0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26`. The 1,526-byte candidate has SHA-256 `975213f17138909d2a4f1e2f963acad3a3ab54fffa7f544ceb883fe0cd792443`.

All 90 editable head words changed. The leading 806 bytes are byte-identical. Each changed value was rounded once to nearest-even F64 from the exact rational parent plus the already frozen rational midpoint times the retained LP direction. The file was read back and decoded. All exact checks used Fraction(new encoded word) minus Fraction(original encoded word).

| Exact check | Observed result |
|---|---:|
| Protected R comparisons | 61,128 |
| Target E comparisons | 9 |
| Box coordinates | 90 |
| Negative rows | 0 |
| First-max violations | 0 |
| Lower-class zero ties | 0 |
| Box violations | 0 |
| Minimum R margin | approximately 0.0013633328642639036 |
| Minimum target slack above original tau | approximately 0.13205625221268155 |
| Minimum box slack | approximately 0.35077155427312334 |
| Actual delta L-infinity norm | approximately 0.6492284457268767 |
| Actual delta squared Euclidean norm | approximately 29.72231213948308 |

Exact rational numerators and denominators remain in RESULTS.json and the private encoding evidence. The displayed decimals are summaries. The exact gate has tolerance zero.

The old weak-label LP result remains **REACHABILITY_UNRESOLVED**. This later ray certificate and physicalization are separate evidence; they do not rewrite that LP result, turn it into a qualified solver point, or establish a minimum-norm edit.

## One cached-head observation

The frozen baseline and selection were reused. The candidate head expression was applied to the retained features in the same split order and batch size of 64: 94 fit batches plus 24 development batches, for 118 cached-head batches and 7,494 scored rows.

| Metric | Parent fit | Candidate cached fit | Parent development | Candidate cached development |
|---|---:|---:|---:|---:|
| Rows | 5,999 | 5,999 | 1,495 | 1,495 |
| Correct | 5,435 | 5,451 | 1,357 | 1,360 |
| Accuracy | 0.905984330721787 | 0.9086514419069845 | 0.9076923076923077 | 0.9096989966555183 |
| Mean CE | 0.2872611967093473 | 0.28403329618164347 | 0.2814154164290691 | 0.2780534648384111 |
| Mean Brier | 0.1401062680742206 | 0.13813780032190645 | 0.14030734123327393 | 0.1378720557357752 |

There were 16 wrong-to-correct transitions in fit and 3 in development, and no correct-to-wrong transitions. The original fixed target, fit original row 0, was corrected. No target was reselected.

The mean gates all passed, but the predeclared protected per-row CE condition failed:

| Gate observation | Fit | Development | Total |
|---|---:|---:|---:|
| Protected rows | 5,435 | 1,357 | 6,792 |
| Protected label changes | 0 | 0 | 0 |
| Protected CE increases | 2,888 | 721 | 3,609 |
| Protected Brier increases, secondary only | 2,865 | 723 | 3,588 |

The cache gate reports old_gates_pass=false, primary_pass=false, split_mean_ce_brier_pass=true, protected_per_row_brier_secondary_pass=false, strict_new_gates_pass=false. Secondary Brier is reported on the same candidate; it did not trigger another candidate or become a new selection rule.

The cache packet copied the baseline features by construction. Its feature-equality boolean is therefore not independent evidence from a physical full forward. RESULTS.json explicitly marks cache_result_is_full_forward=false. No original oracle was called, and there is no actual full-model acceptance result for this candidate.

## Costs and preserved counts

| Operation | Actual count |
|---|---:|
| Encodings attempted/completed | 1 / 1 |
| Candidate parameter decodes | 1 |
| Cached-head batches attempted/completed | 118 / 118 |
| Cached-head rows attempted/completed | 7,494 / 7,494 |
| Original-oracle batches | 0 |
| Original-oracle examples | 0 |
| New baseline forwards | 0 |
| LP / QP / backpropagation calls | 0 / 0 / 0 |
| Official test examples | 0 |
| New target or scale search | 0 |
| Production writes | 0 |

The original train-only loader read 7,494 rows and decoded the two already public parents as metadata. Only the anchored retained baseline NPZ was decoded for this screen, with 16 arrays. Baseline metric reductions covered 7,494 rows. The read-count record is preserved rather than hidden as zero-cost work.

Measured phase times were approximately 0.235 seconds for identity binding, 0.0263 seconds for original input and retained baseline reads, 0.00420 seconds for the one encoding, 1.866 seconds for exact serialized geometry and 0.0545 seconds for cached head/loss scoring.

## Collection and private evidence

All seven public output files and all six private output files were retained, hashed and archived. The separate metadata-only collection job `1a27631314c-10ced-1ad95` completed with exit 0. It performed nine hash/archive/receipt checks and no array decoding, loss computation, model call, solver call or candidate encoding.

The first collection status read failed at SSH transport with exit 255; this is preserved in collection/JOB_FIRST_STATUS_ERROR.json. A later read of the same original job returned authoritative succeeded/exit 0. No collection execution or scientific job was resubmitted.

The private ZIP is 1,539,688 bytes, SHA-256 `00a26992be3145c6cba710bb3e707779abc5343d992bf928b4ed23de195aca9c`. The public ZIP is 7,993 bytes, SHA-256 `4b8169574de9a41a357fa95c84d0e841983b7e425df72e18ef525e057106cb6c`. The private ZIP was completely downloaded in 24 version-pinned chunks. A separate local metadata verifier checked contiguous offsets, all chunk hashes, the complete archive hash and every private/public member against its exact expected bytes and SHA-256. Its five checks passed, without rerunning the science.

Private members contain the candidate, encoded-word arithmetic, all failed row lists and old/new loss arrays, the cached score NPZ, and the input identity audit. Only their names, sizes and hashes are published; the private numerical arrays and candidate weights are not included in this public package. Collection manifests contain the exact retained ROG paths.

## Scope

This stage demonstrates a physically encoded, exactly feasible head edit with favorable aggregate cached metrics and an explicit rejection under the original protected-sample quality contract. It does not demonstrate an accepted repair, an original-oracle improvement, unseen generalization, a live HeptaTrader improvement, a globally optimal NDU policy or internal state/circuit repair.

A future diagnostic may ask whether every positive point on the same ideal ray violates at least one protected CE condition. That would require its own fixed input, interval arithmetic proof and bounded execution. No such derivative calculation or additional scale search is included in this result.
