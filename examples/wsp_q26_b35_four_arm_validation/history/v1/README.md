# Fixed Q26 and B35 four-arm validation

This package is frozen for review and has not executed actual checkpoint forwards, LPs or native calls. Pure qualification passed 23 checks using a three-state graph, a synthetic 49-word serialization and 11 mock-policy calls. No actual checkpoint or snapshot was read during qualification.

## Fixed experiment

The four arms are A, unchanged Q26, exactly prescribed B35, and Q26+B35. A and Q26 reuse source-, word-, state- and profile-bound original complete forwards. Two new offline checkpoints receive only the exact WSP35 B words, with no scaling. Each new arm receives 1,004 original complete predicts and 1,004 independent hidden-layer audits.

There are zero baseline/Q26 re-forwards, extra represent calls, LPs, gradients, native calls, new worlds or scale searches. The existing checkpoint bytes remain unchanged. The resource ceiling is one CPU, 1 GiB, a 180-second scientific child, and a 240-second operator limit. There is one exclusive attempt, with no retry.

The Q26 input's historical directory name contains wsp27_warmstart. This package only reads the exact CANDIDATE.json.gz already bound by WSP32; it never inspects, resumes or launches a WSP27 job.

## Checks and measurements

Original physical B is the fourth output row's 48 weights and its bias. Each edited artifact must preserve every other canonical field and each Q word through serialization and reload. Complete predicts must preserve STOP and the appropriate cached Q score words, reproduce fixed H words, agree on B/logit/terminal words across the two B arms, and reproduce the independent-law strict terminal signs.

All arms use score-implied probability (Fraction(q5)+1)/2 for comparable Brier metrics. Historical returned belief words are absent from the A/Q26 cache. New predict-returned belief is reported separately.

Both laws retain every state, including states with zero candidate occupancy. Root and all-state values, candidate occupancy, terminal reward, stored fees, charge-difference roundoff eta, action transitions and Q×B interaction are reported. The exact candidate-occupancy performance-difference identity and reward-minus-cost/root identity must hold.

The normalized finite point-law graph is the primary exact value object. Exact literal raw-probability-weight values and original float64 DAG values are separate. Each value category and normalized occupancy has 16 world passes.

## Result handling

Structural checks decide whether measurement completed. Negative values and harmful interactions remain in the result; they do not authorize another solve, rescale or parameter choice. No production installation is performed.

A completed measurement concerns these two exposed schedules and the bound numerical profile. It does not jointly repair the 73 opposite-law terminal labels, prove a general global NDU optimum, provide a new holdout result, or validate trading returns.

Root must review the source and qualification, publish and read back an exact commit, then issue a separate GO before the request in UNEXECUTED_REQUEST_TEMPLATE.json may run.

Protocol SHA-256: 30a10b4c3b1aaebe44b329a35ab3eca03f3af3c9740096e7ccf903ea3a7c3ba3
Qualification SHA-256: 0ee8bdbf432213f220e9cabaf4b30eb8e0ccf159fe4d4022fe9d8e40d5bca828
Launcher SHA-256: d8f94e900304aefb3cd18d2e69410bb144247e41ed5822e6f5fb7881b00312ee
