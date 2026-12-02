# Actual paired gauge ablation on three frozen checkpoints

The single sealed trial [46292155255](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46292155255), job 141437944231, completed all three parent preflight checks, all nine selected-head seals and all selected/KEEP DEV and seen-held evaluations. Completion is not a quality success: the original and scale-free methods each passed on two of three parents; horizontal passed on none. This ablation does not establish a better final method.

## Fixed comparison

| Method | DEV and held gate | Target NLL | Retained NLL | All NLL | All top-1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| KEEP | reference | 2.8320956061 | 3.2474404160 | 3.0142643824 | 22.196796% |
| original | 2/3 | 2.6881614319 | 3.3473440957 | 2.9772766353 | 22.959573% |
| horizontal | 0/3 | 2.7193335866 | 3.3167702441 | 2.9813672083 | 22.781592% |
| scale_free | 2/3 | 2.6978496334 | 3.3208967626 | 2.9711159181 | 22.756166% |
| historical_bp | 2/3 | 2.6996834620 | 3.3187790475 | 2.9712166135 | 23.061276% |

These are means of the independent F64 held metrics across the same three parents. Each held cache has 1,311 examples: 736 target and 575 retained. Target classes 0–35 and retained classes 36–71 are already trained labels; “new” in raw records does not mean previously unseen classes. F32 gives identical argmax and gate outcomes. BP128 is the previously frozen historical method, with zero new BP execution here. No equal-total-compute or statistically significant advantage is claimed.

| Parent | Method | Target NLL decrease | Retained NLL increase | Retained top-1 decrease | Joint gate |
| --- | --- | ---: | ---: | ---: | --- |
| 137 | original | 0.1139824547 | 0.0849337745 | 1.043478 pp | PASS |
| 137 | horizontal (ABSTAIN -> KEEP) | 0.0000000000 | 0.0000000000 | 0.000000 pp | FAIL |
| 137 | scale_free | 0.1198029364 | 0.0793766261 | 1.043478 pp | PASS |
| 311 | original | 0.1549382360 | 0.1240300050 | 0.695652 pp | FAIL |
| 311 | horizontal | 0.1611265127 | 0.1185055964 | 0.695652 pp | FAIL |
| 311 | scale_free | 0.1039893287 | 0.0491909879 | 0.000000 pp | PASS |
| 557 | original | 0.1628818320 | 0.0907472594 | 1.391304 pp | PASS |
| 557 | horizontal | 0.1771595458 | 0.0894838878 | 2.260870 pp | FAIL |
| 557 | scale_free | 0.1789456533 | 0.0918014256 | 2.260870 pp | FAIL |

The original gate requires target NLL decrease at least 0.1, retained NLL increase at most 0.1 and retained top-1 decrease at most 0.02, both on DEV and held, with the original fixed roundoff allowance. The scale-free arm changes the passing set from 137/557 to 137/311. The three seen-held results are never used to pick a separate method for each parent.

## What the ablation learned

The scale-free local quadratic improves on the original by 0.0013999454220937624, 0.002473770045401169 and 0.00042788918668648646 for 137/311/557. The full analytic gradient contracts with all completed projected directions to within 6.26e-15 relative L2. These support the local geometry calculations, not a finite-step or generalization theorem.

For 311 the scale1 scale-free proposal fails the original DEV retention test. The unchanged selector therefore chooses scale 0.5 before any held read; its actual held retained-NLL increase is 0.04919098793957177 rather than the original 0.12403000504298012. For 557 both projected methods improve target NLL but reduce retained top-1 by 2.260869565217391 percentage points, exceeding the fixed 2-point gate. This is a concrete failure of local quadratic/likelihood improvement to guarantee the retained decision metric.

For 137 the horizontal generalized-ball phase fails the frozen eigensystem residual check. The failure was not retried or repaired after seeing outcomes. It retains byte-identical KEEP and is explicitly labelled ABSTAIN. Its unfinished numerical phase remains UNKNOWN within its original two-eigensolve bound. The scale-free arm ran according to its separately predeclared path.

## Independent verification

All three original selected heads exactly reproduce their earlier frozen SHA values. Three real weights-only checkpoint loads each verify 126 state tensors and the cached original head. All nine selected payloads are checked against the exact final-F32 radius before the all-head seal; the independent evaluator repeats those nine radius checks.

There are 24 F32 and 24 F64 independent selected/KEEP contexts, 29,496 rows per precision. Maximum score difference is 0.000006000119308069429; maximum group mean-NLL difference is 1.0364376779037343e-7; argmax disagreements are 0. Maximum independently selected DEV metric discrepancy is 3.552713678800501e-15; represented norm discrepancy is 5.084821452783217e-14.

Selection logic for all native candidates is replayed over source-authenticated native records. Only selected and KEEP DEV scores are independently recomputed; the other native DEV candidates are not independently rescored.

## Actual cost, including abstention

The three native children used 1.42658 CPU seconds in total. Completed work was 3 analytic target gradients, 48 exact tied JVPs, 3 train contexts, 3 SVDs, 96 Lyapunov direction solves, 16 completed eigensolves and 32 native DEV contexts. The failed 137 horizontal numerical phase retains up to 2 additional unresolved eigensolves; this is never reported as zero.

The three framework evaluation children used 3.102186 CPU seconds and the original-loader preflight child 0.930205. Their sum plus native children is 5.458971 CPU seconds. Driver process CPU through its result was 0.342303606; its measured body was 0.316426024. The outer waited-child total, including interpreter startup and actual waited descendants, was 5.824691 CPU seconds and 8.680432633 wall seconds, with 237,948 KiB child maximum RSS. The outer wrapper separately recorded 0.031575086 process CPU seconds through its receipt.

All seven fixed direct stage children completed with exit 0 and no timeout. The outer observed its leader without reaping, cleared the owned process group, then reaped exit 0. Its kill_sent flag records this final group cleanup, not a timeout. Outer rusage alone does not prove all descendant CPU complete; that field remains UNVERIFIED, including the synthetic orphan case. No unobserved cost is inferred to be zero. CI installation and compilation are separate setup work, not included in model timing.

There are zero encoder forwards, new BP updates, new blind worlds, post-held choices or promotions. This method is derivative-assisted even though it performs no gradient-descent training.

## Source and receipt integrity

Execution source 69f714e63a8df97be1e7aed7d1d703eeed0d766d, immutable worker reference 99ace8fdcbcadbd1389e3d1b48721703ed7accc1, actual worker ELF 5a74413962e577f710c4d6a7a476dd159eef06a74b4142257fa5e792e50b9f51. Protocol SHA 1a6781bfedebdae1a1b51338de0ec095547831bc4e7fc66203818feed107c56a. The source pin/diff and single head/base/repository workflow guards passed before actual work.

All 17 original JSON receipts were recovered from 66 bounded Base64 records in the completed CI log, decoded independently and matched against each original byte count and SHA-256. RESULT.json is 165,093 bytes with SHA a3823642892cb59e6fc05c1f4c4b769995831c664989c0e0d145e1feaf842c3a. ALL_HEADS_SEALED.json has SHA 46c91939d8840f9bd76a29583625608efd009daff5268a91d7adb9fe26710c3b. The GitHub artifact API reports artifact 15322358389, 66,426 bytes, digest df1c3cb083ce44cd9c369b51aab1c6e401121dfaaf345e756f3ccc271ae39c77; independent ZIP byte verification is not claimed.

Original receipt files are unchanged. AGGREGATE.json and this document are descriptive post-execution analysis, not a revised protocol. Only scalar/hash/process aggregates are published. Raw heads, checkpoint files, feature caches, scores, private output logs and the ELF are excluded. This fixed cached-head experiment does not validate full encoder execution, financial value, arbitrary network understanding, a global NDU optimum or future-world safety.
