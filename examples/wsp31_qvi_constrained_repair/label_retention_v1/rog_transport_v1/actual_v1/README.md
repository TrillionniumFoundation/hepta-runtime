# WSP31 label-retention actual result

## Result and scope

The single frozen ROG request `wsp31-label-repair-rog-20261214-5177-v1` completed as H job `1a275f919a6-10ced-1ab8a`, authoritative succeeded/exit 0. Its unchanged scientific protocol is `a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d`.

The observation took 22.2842 scientific wall seconds and used exactly two LP calls. It used zero QP calls, zero new baseline calls, zero candidate forward batches, zero test examples, zero backpropagation and zero production writes. No candidate was serialized or accepted. Controller completion does not mean a repaired model passed quality gates.

| Parent | Exact upper bound on best signed target margin | Recorded outcome |
|---|---:|---|
| trained_raw | -0.14834070295408164 | EXACT_AFFINE_LABEL_CLOSURE_UNREACHABLE_CERTIFIED |
| trained_anchored_folded | 0.264113458099678 | REACHABILITY_UNRESOLVED |

The raw result excludes the fixed E row 0 at tau=2^-20 within radius 1 and the exact-affine closed label-retention domain for its own protected R. This is a broader domain than the earlier monotone-margin domain. It does not establish impossibility for all machine-only edits, all 166 words, other targets, another radius or upstream representations.

The anchored result is not an impossibility certificate. Its LP dual upper bound is positive. The retained solver direction fails the original fixed-tau exact primal check on 16 retention rows, with minimum exact slack approximately -3.8616166052359035e-16. The reported floating LP optimum and zero reported numerical infeasibility do not override exact arithmetic. As frozen, the runner stopped before QP and did not repair the direction with an epsilon or change the target. The LP's separate reported-t check fails 17 rows; that reported-t check is not the criterion for entering QP.

The raw LP also has tiny exact violations in its returned point, but its negative exact dual certificate establishes the stated domain exclusion independently of that point. Exact certificate numerators and denominators are retained in the case files.

## Quality comparison actually available

Both baselines are the prior SHA-bound WSP31 caches; none was recomputed. Raw fit/development accuracy is 0.7491248541423571 / 0.7591973244147158, with mean CE 0.8777728827952872 / 0.8831986418328498 and Brier 0.40642575910843654 / 0.4010722575132035. Anchored fit/development accuracy is 0.905984330721787 / 0.9076923076923077, with mean CE 0.2872611967093473 / 0.2814154164290691 and Brier 0.1401062680742206 / 0.14030734123327393.

No new candidate reached the primary or secondary machine gates. Those gates therefore have no observed candidate pass or fail value in this run. These exposed fit/development rows do not constitute independent validation. There is no new evidence of quality improvement, degradation, unseen generalization, global NDU optimality or runtime HIA execution.

## Evidence collection

The original public ZIP (42179 bytes, SHA256 aebac0386c80eb178aa035337a1240a981023025ea3470db81e4a553df3e5fa4) and private ZIP (107630 bytes, SHA256 9ee3866719b36df92fec43bef599c212bed276c2bf9d3ebfa2fbdfe92be2914d) were retrieved using version-bound binary reads. All 21 public ZIP members and all 7 private ZIP members, including each archive manifest, were inventoried. Every declared member size and SHA matched; duplicate paths, traversal, symlinks and undeclared members were excluded. Scientific completion, result, public/private manifest and per-case identities matched. The external attempt receipt is byte-identical to the public archive's TRANSPORT_RECEIPT.json.

COLLECTION_AUDIT.json records 13 checks, all passing, plus an all_checks_passed summary. This is a packaging, identity and counter audit; it is not an independent recomputation of the LP dual bound. The exact executed stdlib collection source is retained. Private solver vectors and multiplier arrays remain outside the public package.

The original Kaggle request remains retired for this research. Its input owner was NOT_STARTED before the ROG run. No new private-input upload, notebook submission, route retry or old metadata-probe retry occurred. Ordinary launcher writes and atomic replacement are not claimed to provide filesystem-crash durability; the operator's durable job evidence is a separate mechanism.

## Unexecuted follow-up

A separate static proposal may examine the fixed anchored LP ray lambda*delta, using exact rational intersections of all original retention, E and box constraints. Such a certificate would require its own frozen input/source review before evaluation. No ray arithmetic scan, re-solve, direction change, target reselection or candidate evaluation is included in this completed run, whose recorded outcome remains REACHABILITY_UNRESOLVED.
