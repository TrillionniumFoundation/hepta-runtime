# AWE-bench public-record arithmetic reconstruction

This bounded replay checks the 69 primary public score records and recomputes the existing judge-panel rule only for the four numerical successes. It does not run an editor, judge, original model, backpropagation or forward generation. The original model weights and per-output generations are not reproduced.

The source is pinned to chi2liu/awe-bench commit a67d4d59a94b4f9c2b309b5f8e440f02136cef12. Each of the 89 original UTF-8 files in PUBLIC_RECORD_INPUTS.json has an independent Git blob identity and SHA256 in PROTOCOL_FROZEN.json. The complete 69-run selection is fixed before this independent arithmetic, and the four existing success flags and author headline were already known. This is not a blind experiment.

T3 reference generation files are absent from that complete source tree. The program uses the full-precision public reference/summary.json, records that provenance, and compares every recomputed numeric field to the stored score. It does not silently substitute rounded task-level reference summaries. A numeric discrepancy remains in RESULTS; numeric thresholds are never relaxed. The 1e-12 tolerance only compares already recorded floating-point numbers.

Run once in a new output directory:

```sh
python -I -B reanalyse.py --protocol PROTOCOL_FROZEN.json --inputs PUBLIC_RECORD_INPUTS.json --output evidence_v1
```

Resource limits: 10 CPU seconds, 256 MiB, 30-second alarm. The source verifies itself and every frozen input before analysis. Public judge votes are treated as stored labels; their truth and all 69 panel agreement are not re-audited. Upstream files are data only and are never executed. New source and protocol are for this reconstruction; included upstream data retain the attached Apache-2.0 license.

Primary sources: https://arxiv.org/abs/2612.06726 ; https://github.com/chi2liu/awe-bench/tree/a67d4d59a94b4f9c2b309b5f8e440f02136cef12 .
