# WSP35 actual result: fixed-snapshot independent-law B capacity

## Outcome

One explicitly authorized recovery execution completed on ROG at 2026-12-14 16:53 UTC. The independent-law terminal labels are strictly affine separable on the frozen WSP30 representation: the returned binary64 candidate has **1,004 strictly positive exact signed margins out of 1,004**. No B weights were installed.

The original B direction has 188 negative signed margins under the learned law and 161 under the independent law. These counts diagnose this specific affine readout relative to the frozen oracle labels. They do not prove a state-representation capacity failure, a full-predict machine-sign error, or a global NDU defect.

Evidence: [RESULTS](evidence/run/RESULTS.json), [original B](evidence/run/ORIGINAL_B.json), [independent capacity certificate report](evidence/run/INDEPENDENT_CAPACITY.json).

## Original direction and certified candidate

| Affine direction and law | IID positive / negative / zero | OOD positive / negative / zero | Total positive / negative / zero |
| --- | --- | --- | --- |
| Original B, learned law | 371 / 88 / 0 | 445 / 100 / 0 | 816 / 188 / 0 |
| Original B, independent law | 351 / 108 / 0 | 492 / 53 / 0 | 843 / 161 / 0 |
| Returned candidate, independent law | Per-world candidate margins are retained in private witness | Same fixed shared 49-dimensional direction | 1004 / 0 / 0 |

All 1,004 states were retained, split 459 IID and 545 OOD. Each law has 1,004 strict terminal comparisons, zero ties and zero exclusions. The 49 coordinates include the affine bias. The current snapshot contains the same fixed WSP30 hidden arrays; no hidden representation was recomputed.

For the normalized box problem, the exact lower bound is

```text
L = 23595084570014641571359269599813
    / 20769187434139310514121985316880384
  ≈ 0.0011360619978435106
```

The exactly evaluated normalized dual gives

```text
U = 12080683299876557737230747590036131
    / 10633823966279328493557627517212295168
  ≈ 0.0011360619978462434

U - L ≈ 2.7327457142085714e-15
```

The positive conclusion comes from exact Fraction evaluation of the actual stored binary64 beta, not the solver's success flag. The candidate is inside the unit box, so its exact normalizing scale is one. Its binary64 SHA-256 is `bd1171b76c0db73b530c0253f93ba0af4257f7ad8ba0cc95b48c6e3eb231faf9`.

The extracted dual is nonnegative and exactly normalized with support 28. Its stationarity residual is nonzero, so it supplies an exact finite-box upper bound and is not a nonseparability certificate. No RREF reconstruction was attempted because the strict positive primal certificate already resolved the prescribed question.

## Scientific interpretation

The result closes the narrowly defined capacity question for the **independent law on this frozen finite representation**. Retraining the representation is not necessary to realize these terminal affine signs on these 1,004 states. It does not establish the best model for future states.

WSP33 established 73 states with opposite strict terminal labels across the two laws. Since the new direction agrees with all independent-law labels, elementary label comparison implies that its affine signs disagree with the learned-law labels on exactly those 73 states. This is a logical consequence of the existing strict-label counts and the new certificate, not an additional solver run or a full-model measurement. It does not make both laws jointly realizable by one law-blind terminal sign.

Installing B may change the magnitude of sigmoid belief and terminal scores as well as their signs. Those magnitudes compete with STOP and continuation Q, so good terminal signs do not imply better trajectory value. A subsequent frozen four-arm comparison of baseline, existing Q26, B35 and Q26+B35 must verify actual serialized B words, the physical readout mapping, complete forward behavior, and both laws' policy values. There is no scale search or new optimization in this result.

No complete policy, NDU, profit, generalization, cross-platform, historical WSP28/WSP29 pass, or production-adoption claim is made.

## Actual numerical cost

The recovery used one CPU with the original 1 GiB / 240-second operator envelope. Scientific wall time was 1.374486927 seconds; host-launcher wall time was 1.487027034 seconds.

Exactly one independent-law LP returned. Solver wall time was 0.053580763 seconds, CPU time 0.051718328 seconds, with 146 iterations. READY/GO collection took 0.088663202 seconds, including worker exit, within the unchanged 30-second acceptance window. There were zero learned-law or joint-law LPs, zero model forwards, zero hidden recomputations, zero native calls and zero parameter installations.

[LP supervisor](evidence/run/LP_SUPERVISOR.json) records one worker launch attempt, one started worker, one confirmed solver return and no accepted late result. [Population](evidence/run/POPULATION.json) records the eight arrays read from the existing snapshot.

## Original unknown execution and explicit recovery

The original job `1a2754d27cd-10ced-19f54` remains historically unknown and retains a possible cost of one LP call. The formal retirement fence prohibits future original launch but does not retrospectively certify nonexecution or global quiescence.

The separately published recovery used new job `1a27578c55c-10ced-1a2e1`, new runtime key `wsp35-current-snapshot-recovery-01-20261214-5177`, and recovery publication commit `0177f58a8845bd308d5a884c981481ee66912dd0`. Both original unit scopes were absent before and after bounded checks, the known PID was absent, and the original shared science claim was absent before the unchanged launcher's atomic claim.

The campaign therefore records **one confirmed LP return and a possible total of two LP calls**, with the historical unknown preserved. The new result is never relabelled as the original job's success. See [cost ledger](evidence/COST_LEDGER.json) and [recovery admission](evidence/recovery/RECOVERY_ADMISSION.json).

## Complete evidence identity

The complete private ZIP is 1,387,641 bytes with SHA-256 `dea6ed7fdba3f8d6f9e03d6d8039686718c65f05408b382343524cc06ff88185`. It contains 20 members. All member bytes and hashes, the seven public-manifest members, six private-manifest members, and COMPLETE linkage were checked after transfer. The archive retains the actual candidate, original-B witnesses and exact problem rows privately; public publication contains summaries, manifests and receipts.

[Archive audit](evidence/ARCHIVE_IDENTITY_AUDIT.json) records the complete identity check. Archive transport and this audit did not run a model or solver.
