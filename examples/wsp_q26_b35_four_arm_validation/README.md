# Fixed Q26 and B35 four-arm validation — v4 post-fence transport

This v4 request is frozen for review and remains unexecuted. The v2 failure and v3 UNKNOWN operator outcome are retained; the v3 scientific gate was conditionally closed by the successful separate fence. Pure qualification passed 23 checks using a three-state graph, a synthetic 49-word serialization and 11 mock-policy calls. No actual checkpoint or snapshot was read during qualification.

## Fixed experiment

The four arms are A, unchanged Q26, exactly prescribed B35, and Q26+B35. A and Q26 reuse source-, word-, state- and profile-bound original complete forwards. Two new offline checkpoints receive only the exact WSP35 B words, with no scaling. Each new arm receives 1,004 original complete predicts and 1,004 independent hidden-layer audits.

There are zero baseline/Q26 re-forwards, extra represent calls, LPs, gradients, native calls, new worlds or scale searches. The existing checkpoint bytes remain unchanged. The resource ceiling is one CPU, 1 GiB, a 180-second scientific child, and a 240-second operator limit. There is one exclusive attempt, with no retry.

The Q26 input's historical directory name contains wsp27_warmstart. This package only reads the exact CANDIDATE.json.gz already bound by WSP32; it never inspects, resumes or launches a WSP27 job.

## Checks and measurements

Original physical B is the fourth output row's 48 weights and its bias. Each edited artifact must preserve every other canonical field and each Q word through serialization and reload. Complete predicts must preserve STOP and the appropriate cached Q score words, reproduce fixed H words, agree on B/logit/terminal words across the two B arms, and reproduce the independent-law strict terminal signs.

All arms use score-implied probability (Fraction(q5)+1)/2 for comparable calibration. The v2 report separates soft-target squared error (p-y)^2 from expected single-class Bernoulli Brier (p-y)^2+y(1-y). A two-class sum convention doubles the latter. Legacy brier-named fields retain their soft-target values and are explicitly labeled; both metrics are reported for all-state, root, fixed-baseline-occupancy and own-policy-occupancy weights. The variance term cannot be omitted for between-policy own-occupancy comparisons. Historical returned belief words are absent from the A/Q26 cache. New predict-returned belief is reported separately.

Both laws retain every state, including states with zero candidate occupancy. Root and all-state values, candidate occupancy, terminal reward, stored fees, charge-difference roundoff eta, action transitions and Q×B interaction are reported. The exact candidate-occupancy performance-difference identity and reward-minus-cost/root identity must hold.

The normalized finite point-law graph is the primary exact value object. Exact literal raw-probability-weight values and original float64 DAG values are separate. Each value category and normalized occupancy has 16 world passes.

## Result handling

Structural checks decide whether measurement completed. Negative values and harmful interactions remain in the result; they do not authorize another solve, rescale or parameter choice. No production installation is performed.

A completed measurement concerns these two exposed schedules and the bound numerical profile. It does not jointly repair the 73 opposite-law terminal labels, prove a general global NDU optimum, provide a new holdout result, or validate trading returns.

Root must review the source and qualification, publish and read back an exact commit, then issue a separate GO before the request in UNEXECUTED_REQUEST_TEMPLATE.json may run.

Protocol SHA-256: 9860b06320f868b70e1aa42060e3b48c89c0a81b8de0bb682f1ff0e8d43cfa64
Qualification SHA-256: 0ee8bdbf432213f220e9cabaf4b30eb8e0ccf159fe4d4022fe9d8e40d5bca828
Launcher SHA-256: 522d01a7ec65456b32e805e20b8e7fcdce8d8e2596f4898930bb90e3e37f8e26

## Retained preparation history and planned counters

The unexecuted v1 protocol and its 23-check pure qualification are retained unchanged. Root review identified the metric definition issue before science. A separate Fraction-only amendment qualification passed 16 checks, bringing cumulative preparation checks to 39 across two invocations. It did not repeat the original 23 checks or invoke any synthetic/actual prediction, actual checkpoint, snapshot, LP, native code or launcher. Only finite_value.py and run_four_arm.py changed among the twelve original Python sources.

Amendment qualification SHA-256: 1c5262b8616bc3afc79168c92eb20cba309ece220f58eaf38d13e4f1c716070c

All counters in the pre-execution protocol and publication manifest are planned counters expected for one completed future measurement. They are not observed completed work. Confirmed four-arm model calls remain zero. v1 is unexecuted history, v2 is a retained input-contract failure, and v3 retains its UNKNOWN operator history plus the separate conditional scientific-gate proof. Only this distinct v4 request can receive a new authorization after publication and review.

## Retained failed v2 attempt and exact path correction

The v2 child for c199542b06a1f42f77947025592e186403ebe5fc executed once and failed at archive-member validation before arrays, candidate construction or forwards. It has confirmed zero model, hidden, LP and native calls; its original claim, protocol, receipts and private failure archive remain unchanged. This v3 package corrects fourteen WSP32 public ZIP member names and three consumer dictionary keys. Every archive and member byte identity remains unchanged, and exact set equality stays mandatory. The launcher changes only its unique new key and exclusive new directory. See ARCHIVE_CONTRACT_FIX.md and the bound read-only metadata diagnosis/receipt.

The v3 operator was dispatched once and remains UNKNOWN. The separate fence succeeded at its mandatory pre-scientific exclusive mkdir. Under the stated stable-parent/no-removal invariant, it closes the old scientific possibility without asserting operator success or global quiescence. Its directory must remain in place. See POST_FENCE_TRANSPORT.md for the full conditional scope and immutable receipts.

This v4 request is a separately counted prospective third scientific-request dispatch. The earlier 39 pure checks are not rerun. New source is under four_arm_source_v4; the fixed key is wsp-q26-b35-four-arm-post-fence-20261214-5177-v1. Its source, five inputs, four arms, model-call counts and time/resource limits retain the v3 scientific contract. The outer preflight additionally binds the successful prior fence. No claim is made that inode observations independently prove absence of external directory replacement.
